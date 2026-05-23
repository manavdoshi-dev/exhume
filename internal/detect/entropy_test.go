package detect

import "testing"

func TestShannonEntropy(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantMin float64
		wantMax float64
	}{
		{"empty", "", 0, 0},
		{"single repeated char has zero entropy", "aaaaaaaa", 0, 0.01},
		{"dictionary word is low", "password", 2.0, 3.0},
		{"random base64-ish is high", "aB3kZ9qW1xY7tR2mNpL5", 3.5, 5.0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ShannonEntropy(c.in)
			if got < c.wantMin || got > c.wantMax {
				t.Fatalf("entropy(%q) = %.3f, want in [%.2f, %.2f]", c.in, got, c.wantMin, c.wantMax)
			}
		})
	}
}
