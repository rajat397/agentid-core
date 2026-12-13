package agentid

import "testing"

func TestEvidenceVerifyExitCode(t *testing.T) {
	cases := []struct {
		name       string
		hasFailure bool
		pqPending  int
		want       int
	}{
		{"clean", false, 0, 0},
		{"pending pq is not success", false, 1, 3},
		{"failure wins over pending", true, 2, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceVerifyExitCode(tc.hasFailure, tc.pqPending); got != tc.want {
				t.Fatalf("exit = %d want %d", got, tc.want)
			}
		})
	}
}
