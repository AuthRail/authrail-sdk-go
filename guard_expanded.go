package authrail

import (
	"regexp"
	"sort"
	"strings"
)

var targetedVersionsV3 = map[string]string{"authrail_redact_text_v3_1": "ed40b299a623ce1fd4410627d8c818acafde12c2f7fdd4af81cff8b192e3316c", "authrail_redact_text_v3_2": "b97147c9055421b83c87c77860359d252aee5d41943d20aa23a956f1135312c5", "authrail_redact_text_v3_3": "f24527c5aa338e4d9c03aa3a072575fb148524dcc41386df11c12102e09e0314", "authrail_redact_text_v3_4": "08f3f3e05c2c325c48a025c7f46e2ba4b9a6fe9eb3607e6dc21ab85e27765704", "authrail_redact_text_v3_5": "22bb6e64fbaebb9ef658a446f9c808cfe0a6f0badfb7022929e8cccd055a9b9c", "authrail_redact_text_v3_6": "23164d76f736d4fc0288e19ce5b42b8fbb18ce93856aaffb66cb079644258738", "authrail_redact_text_v3_7": "59fed272037e9f42bad7b5d44c774d5987499f07fde31067f51ad5bbd0edeeeb"}
var targetedTokensV3 = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:proj-|svcacct-|ant-api[0-9]{2}-)?[A-Za-z0-9_-]{20,200}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,200}|xox[baprs]-[A-Za-z0-9-]{20,200}|AIza[A-Za-z0-9_-]{35}|glpat-[A-Za-z0-9_-]{20,100}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{16,200}|eyJ[A-Za-z0-9_-]{5,200}\.[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{8,500}`)
var targetedEmailsV3 = regexp.MustCompile("[A-Za-z0-9!#$%&'*+/=?^_`{|}~-][A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
var targetedCardsV3 = regexp.MustCompile(`[0-9](?:[0-9 \t\x{00a0}-]*[0-9])?`)
var targetedTldV3 = regexp.MustCompile(`^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$`)

func targetedTokenByteV3(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}
func redactTargetedV3(text string, mask int) string {
	spans := [][2]int{}
	if mask&1 != 0 {
		for _, label := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY"} {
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
		for _, m := range targetedTokensV3.FindAllStringIndex(text, -1) {
			if (m[0] == 0 || !targetedTokenByteV3(text[m[0]-1])) && (m[1] == len(text) || !targetedTokenByteV3(text[m[1]])) {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	if mask&2 != 0 {
		for _, m := range targetedEmailsV3.FindAllStringIndex(text, -1) {
			if m[0] > 0 && (targetedTokenByteV3(text[m[0]-1]) || strings.ContainsRune(".!#$%&'*+/=?^_`{|}~@-", rune(text[m[0]-1]))) || m[1] < len(text) && (targetedTokenByteV3(text[m[1]]) || strings.ContainsRune("@-", rune(text[m[1]]))) {
				continue
			}
			candidate := text[m[0]:m[1]]
			local, domain, _ := strings.Cut(candidate, "@")
			if len(candidate) <= 254 && !strings.Contains(local, "..") && !strings.HasSuffix(local, ".") && targetedTldV3.MatchString(domain[strings.LastIndex(domain, ".")+1:]) {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	if mask&4 != 0 {
		for _, m := range targetedCardsV3.FindAllStringIndex(text, -1) {
			digits := strings.NewReplacer(" ", "", "-", "", "\t", "", "\u00a0", "").Replace(text[m[0]:m[1]])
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
