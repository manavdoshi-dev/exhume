package detect

import "math"

// ShannonEntropy returns the Shannon entropy of s in bits per character. High
// values (~4+ for base64-ish strings) indicate randomness consistent with a
// key or token rather than a dictionary word.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]float64
	n := 0
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
		n++
	}
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := c / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}
