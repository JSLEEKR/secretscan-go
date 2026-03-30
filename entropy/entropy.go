// Package entropy implements Shannon entropy calculation for secret detection.
package entropy

import "math"

// Shannon calculates the Shannon entropy of a string.
// Returns bits per character. Higher values indicate more randomness.
// A truly random hex string has ~4.0 bits; base64 has ~5.17 bits.
func Shannon(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}

	length := float64(len([]rune(s)))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// IsHighEntropy checks if a string exceeds the given entropy threshold.
func IsHighEntropy(s string, threshold float64) bool {
	return Shannon(s) >= threshold
}

// ShannonForCharset calculates entropy considering only characters in the given charset.
// This is useful for detecting base64 or hex encoded secrets.
func ShannonForCharset(s string, charset string) float64 {
	if len(s) == 0 {
		return 0
	}

	charSet := make(map[rune]bool)
	for _, r := range charset {
		charSet[r] = true
	}

	filtered := make([]rune, 0, len(s))
	for _, r := range s {
		if charSet[r] {
			filtered = append(filtered, r)
		}
	}

	if len(filtered) == 0 {
		return 0
	}

	freq := make(map[rune]int)
	for _, r := range filtered {
		freq[r]++
	}

	length := float64(len(filtered))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// Common character sets for entropy calculation.
const (
	Base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	HexChars    = "0123456789abcdefABCDEF"
)
