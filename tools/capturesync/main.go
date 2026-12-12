// Command capturesync replaces marker-delimited capture blocks in the
// playground page with freshly generated CLI output.
//
// Usage: capturesync FILE DEMO EVIDENCE PQ FLOW_ALLOW DOWNLOAD
//
// Each body replaces the text between <!-- NAME_START --> and
// <!-- NAME_END --> markers (markers retained), mirroring the previous
// Python helper byte-for-byte: START + "\n" + body + "\n" + END.
package main

import (
	"fmt"
	"os"
	"regexp"
)

func main() {
	if len(os.Args) != 7 {
		fmt.Fprintf(os.Stderr, "usage: capturesync FILE DEMO EVIDENCE PQ FLOW_ALLOW DOWNLOAD\n")
		os.Exit(2)
	}
	path := os.Args[1]
	bodies := map[string]string{
		"DEMO_CAPTURE":     os.Args[2],
		"EVIDENCE_CAPTURE": os.Args[3],
		"PQ_CAPTURE":       os.Args[4],
		"FLOW_ALLOW_DATA":  os.Args[5],
		"DOWNLOAD_CAPTURE": os.Args[6],
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s := string(data)
	for _, name := range []string{"DEMO_CAPTURE", "EVIDENCE_CAPTURE", "PQ_CAPTURE", "FLOW_ALLOW_DATA", "DOWNLOAD_CAPTURE"} {
		body := bodies[name]
		re := regexp.MustCompile(`(?s)(<!-- ` + name + `_START -->).*?(<!-- ` + name + `_END -->)`)
		if !re.MatchString(s) {
			fmt.Fprintf(os.Stderr, "capturesync: markers for %s not found in %s\n", name, path)
			os.Exit(1)
		}
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			sub := re.FindStringSubmatch(m)
			return sub[1] + "\n" + body + "\n" + sub[2]
		})
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("captures synced into", path)
}
