package authrail

import (
	"regexp"
	"sort"
	"strings"
)

var targetedVersionsV2 = map[string]string{"authrail_redact_text_v2_1": "a6059f5ea2a6e9bc618f2ee7b91238e0b975a11eaff8cdb7368071e4f1056674", "authrail_redact_text_v2_2": "05dc6d6f033ad24578c9965dffaddc9e8a66454c9987f1a5dbae0ac14d3bbeb7", "authrail_redact_text_v2_3": "2cbbbf7a02c54108dcf18a4f4e348f0c7ad602831b04a83ab1126a24aa5b1516", "authrail_redact_text_v2_4": "9d655fd28609d8adc5db8b1db3cf2648d9cc00006fffaf728b60c7889bf01807", "authrail_redact_text_v2_5": "6d237e9e396e9d9d871ca95a31873ca4640eac11cbbabcccdaeb6ec564c4f18c", "authrail_redact_text_v2_6": "4974dc15a88bf86e0d24dcf6698c6efc1f73dbafc31ca2b3b01cace2213dd839", "authrail_redact_text_v2_7": "48ddfd9dd679e92bd7e0ecc569e0680837d64b75373b89852fa5560da7aab403"}

var targetedTokensV2 = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}`)
var targetedEmailsV2 = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+`)
var targetedCardsV2 = regexp.MustCompile(`[0-9](?:[0-9 -]*[0-9])?`)
var targetedTldV2 = regexp.MustCompile(`^[A-Za-z]{2,63}$`)

func targetedTokenByteV2(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}
func redactTargetedV2(text string, mask int) string {
	spans := [][2]int{}
	if mask&1 != 0 {
		for _, label := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"} {
			opening := "-----BEGIN " + label + "-----"
			closing := "-----END " + label + "-----"
			offset := 0
			for offset < len(text) {
				rel := strings.Index(text[offset:], opening)
				if rel < 0 {
					break
				}
				start := offset + rel
				end := strings.Index(text[start+len(opening):], closing)
				offset = len(text)
				if end >= 0 {
					offset = start + len(opening) + end + len(closing)
				}
				spans = append(spans, [2]int{start, offset})
			}
		}
		for _, m := range targetedTokensV2.FindAllStringIndex(text, -1) {
			if (m[0] == 0 || !targetedTokenByteV2(text[m[0]-1])) && (m[1] == len(text) || !targetedTokenByteV2(text[m[1]])) {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	if mask&2 != 0 {
		for _, m := range targetedEmailsV2.FindAllStringIndex(text, -1) {
			if m[0] > 0 && (targetedTokenByteV2(text[m[0]-1]) || strings.ContainsRune(".%+@-", rune(text[m[0]-1]))) || m[1] < len(text) && (targetedTokenByteV2(text[m[1]]) || strings.ContainsRune("@-", rune(text[m[1]]))) {
				continue
			}
			candidate := text[m[0]:m[1]]
			local, domain, _ := strings.Cut(candidate, "@")
			if len(candidate) <= 254 && !strings.Contains(local, "..") && !strings.HasSuffix(local, ".") && targetedTldV2.MatchString(domain[strings.LastIndex(domain, ".")+1:]) {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	if mask&4 != 0 {
		for _, m := range targetedCardsV2.FindAllStringIndex(text, -1) {
			digits := strings.NewReplacer(" ", "", "-", "").Replace(text[m[0]:m[1]])
			if len(digits) < 13 || len(digits) > 19 || strings.Trim(digits, digits[:1]) == "" {
				continue
			}
			sum := 0
			double := false
			for i := len(digits) - 1; i >= 0; i-- {
				n := int(digits[i] - '0')
				if double {
					n *= 2
					if n > 9 {
						n -= 9
					}
				}
				sum += n
				double = !double
			}
			if sum%10 == 0 {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i][0] == spans[j][0] {
			return spans[i][1] < spans[j][1]
		}
		return spans[i][0] < spans[j][0]
	})
	merged := [][2]int{}
	for _, span := range spans {
		n := len(merged)
		if n > 0 && span[0] <= merged[n-1][1] {
			if span[1] > merged[n-1][1] {
				merged[n-1][1] = span[1]
			}
		} else {
			merged = append(merged, span)
		}
	}
	var output strings.Builder
	offset := 0
	for _, span := range merged {
		output.WriteString(text[offset:span[0]])
		output.WriteString("[REDACTED]")
		offset = span[1]
	}
	output.WriteString(text[offset:])
	return output.String()
}
