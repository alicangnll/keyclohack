package version

import "testing"

func TestParse(t *testing.T) {
	cases := []string{"26.3.1", "19.0.3.redhat-00001", "24.0.3", "999.0.0-SNAPSHOT", "1.2", "v26.0.0"}
	for _, in := range cases {
		v, err := Parse(in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		if v.String() != in {
			t.Fatalf("Parse(%q).String() = %q", in, v.String())
		}
	}
	if _, err := Parse("not-a-version"); err == nil {
		t.Fatal("expected error for invalid version")
	}
}

func TestCompare(t *testing.T) {
	a := MustParse("26.3.1")
	b := MustParse("26.4.15")
	if a.Compare(b) != -1 || b.Compare(a) != 1 || a.Compare(a) != 0 {
		t.Fatal("unexpected comparison result")
	}
	if !MustParse("26.10.0").GreaterOrEqual(MustParse("26.9.9")) {
		t.Fatal("numeric comparison failed")
	}
}

func TestCheckAny(t *testing.T) {
	ranges := []string{">=26.0.0 <26.4.15", ">=26.5.0 <26.6.6", ">=26.7.0 <26.7.2"}
	cases := []struct {
		v    string
		want bool
	}{
		{"26.0.0", true},
		{"26.3.1", true},
		{"26.4.15", false},
		{"26.5.5", true},
		{"26.6.6", false},
		{"26.7.0", true},
		{"26.7.1", true},
		{"26.7.2", false},
		{"25.0.0", false},
	}
	for _, tc := range cases {
		got, known, err := CheckAny(ranges, MustParse(tc.v))
		if err != nil {
			t.Fatalf("CheckAny(%s): %v", tc.v, err)
		}
		if !known {
			t.Fatalf("CheckAny(%s): version not known", tc.v)
		}
		if got != tc.want {
			t.Fatalf("CheckAny(%s) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestDocStyleRange(t *testing.T) {
	r, err := ParseRange("26.0.0 <= x < 26.4.15")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Contains(MustParse("26.3.1")) {
		t.Fatal("expected 26.3.1 inside range")
	}
	if r.Contains(MustParse("26.4.15")) {
		t.Fatal("expected upper bound exclusive")
	}
	r2, err := ParseRange("< 18.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Contains(MustParse("17.0.0")) || r2.Contains(MustParse("18.0.0")) {
		t.Fatal("expected <18.0.0 range semantics")
	}
}

func TestUnknownVersion(t *testing.T) {
	affected, known, err := CheckAny([]string{"<18.0.0"}, nil)
	if err != nil || affected || known {
		t.Fatalf("expected unknown version result, got affected=%v known=%v err=%v", affected, known, err)
	}
}
