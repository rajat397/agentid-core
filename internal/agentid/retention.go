package agentid

import (
	"fmt"
	"os"
	"strings"
)

func VerifyArchive(path string, receipt *Receipt) []string {
	problems := []string{}
	attributes := AsMap(AsMap(receipt.Resource)["attributes"])
	data, err := os.ReadFile(path)
	if err != nil {
		return append(problems, "archive unreadable: "+err.Error())
	}
	if got := DigestSHA256(data); got != StringValue(attributes["digest"]) {
		problems = append(problems, "archive digest mismatch")
	}
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			lines++
		}
	}
	if lines != IntValue(attributes["count"]) {
		problems = append(problems,
			fmt.Sprintf("archive count %d does not match receipt count %v",
				lines, attributes["count"]))
	}
	if receipt.ActionType != "archive" {
		problems = append(problems, "receipt is not an ARCHIVE receipt")
	}
	return problems
}

func stringsToAny(values []string) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}

func IsTombstoned(ledger *Ledger, subjectRef string) bool {
	for _, receipt := range ledger.Receipts {
		if receipt.ActionType != "tombstone" {
			continue
		}
		attributes := AsMap(AsMap(receipt.Resource)["attributes"])
		if StringValue(attributes["subject_ref"]) == subjectRef {
			return true
		}
	}
	return false
}
