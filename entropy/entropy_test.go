package entropy

import (
	"math"
	"testing"
)

func TestShannonEmpty(t *testing.T) {
	if got := Shannon(""); got != 0 {
		t.Errorf("Shannon(\"\") = %f, want 0", got)
	}
}

func TestShannonSingleChar(t *testing.T) {
	if got := Shannon("aaaa"); got != 0 {
		t.Errorf("Shannon(\"aaaa\") = %f, want 0", got)
	}
}

func TestShannonTwoChars(t *testing.T) {
	got := Shannon("ab")
	if math.Abs(got-1.0) > 0.01 {
		t.Errorf("Shannon(\"ab\") = %f, want ~1.0", got)
	}
}

func TestShannonHighEntropy(t *testing.T) {
	// A random-looking string should have high entropy
	got := Shannon("aB3$xZ9!kL2@mN7#")
	if got < 3.5 {
		t.Errorf("Shannon(random-looking) = %f, want >= 3.5", got)
	}
}

func TestShannonLowEntropy(t *testing.T) {
	got := Shannon("aaaaabbbbb")
	if got > 1.1 {
		t.Errorf("Shannon(repetitive) = %f, want < 1.1", got)
	}
}

func TestShannonAWSKey(t *testing.T) {
	// Real AWS keys have entropy around 3.0-4.0
	got := Shannon("AKIAIOSFODNN7EXAMPLE")
	if got < 2.5 {
		t.Errorf("Shannon(AWS key) = %f, want >= 2.5", got)
	}
}

func TestShannonBase64(t *testing.T) {
	got := Shannon("dGhpcyBpcyBhIHRlc3Q=")
	if got < 3.0 {
		t.Errorf("Shannon(base64) = %f, want >= 3.0", got)
	}
}

func TestShannonHex(t *testing.T) {
	got := Shannon("a1b2c3d4e5f6a7b8c9d0")
	if got < 3.0 {
		t.Errorf("Shannon(hex) = %f, want >= 3.0", got)
	}
}

func TestIsHighEntropy(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		threshold float64
		want      bool
	}{
		{"high entropy above threshold", "aB3$xZ9!kL2@mN7#", 3.0, true},
		{"low entropy below threshold", "aaaa", 1.0, false},
		{"at threshold", "ab", 1.0, true},
		{"empty string", "", 0.0, true},
		{"empty above zero", "", 0.1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsHighEntropy(tt.input, tt.threshold)
			if got != tt.want {
				t.Errorf("IsHighEntropy(%q, %f) = %v, want %v", tt.input, tt.threshold, got, tt.want)
			}
		})
	}
}

func TestShannonForCharset(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		charset string
		wantMin float64
	}{
		{"hex chars only", "a1b2c3d4e5f6", HexChars, 3.0},
		{"base64 chars", "dGhpcyBpcw==", Base64Chars, 2.0},
		{"no matching chars", "!@#$%^", "abc", 0},
		{"empty input", "", HexChars, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShannonForCharset(tt.input, tt.charset)
			if got < tt.wantMin {
				t.Errorf("ShannonForCharset(%q, %q) = %f, want >= %f", tt.input, tt.charset, got, tt.wantMin)
			}
		})
	}
}

func TestShannonUnicode(t *testing.T) {
	// Unicode characters should be counted as runes
	got := Shannon("한글테스트abc123")
	if got < 3.0 {
		t.Errorf("Shannon(unicode mix) = %f, want >= 3.0", got)
	}
}

func TestShannonAllUnique(t *testing.T) {
	// Each character appears exactly once - max entropy for this length
	got := Shannon("abcdefghij")
	expected := math.Log2(10)
	if math.Abs(got-expected) > 0.01 {
		t.Errorf("Shannon(all unique 10) = %f, want ~%f", got, expected)
	}
}

func BenchmarkShannon(b *testing.B) {
	s := "AKIAIOSFODNN7EXAMPLEAKIAIOSFODNN7EXAMPLE"
	for i := 0; i < b.N; i++ {
		Shannon(s)
	}
}
