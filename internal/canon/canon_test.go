package canon

import (
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestDecodeLimitsEveryArray(t *testing.T) {
	list := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]" }
	for _, tc := range []struct {
		input string
		ok    bool
	}{
		{list(3), true},
		{list(4), false},
		{`[1,2,3,null]`, false},
		{`[[],[],[1,2,3,4]]`, false},
		{`{"a":{"b":` + list(4) + `}}`, false},
		{`{"a":` + list(3) + `,"b":` + list(3) + `}`, true},
		{`{"a":1,"b":2,"c":3,"d":4}`, true},
	} {
		var got any
		if err := DecodeWithLimit([]byte(tc.input), &got, 3); (err == nil) != tc.ok || (err != nil && got != nil) {
			t.Errorf("%s: %v, %v", tc.input, got, err)
		}
	}
	var got []struct{}
	if err := Decode([]byte(list(MaxArray)), &got); err != nil || len(got) != MaxArray {
		t.Errorf("longest array: %d elements, %v", len(got), err)
	}
	if Decode([]byte(list(MaxArray+1)), &got) == nil {
		t.Error("accepted an array above the limit")
	}
}

func TestRFC8785AppendixBNumbers(t *testing.T) {
	vectors := map[uint64]string{
		0x0000000000000000: "0", 0x8000000000000000: "0",
		0x0000000000000001: "5e-324", 0x8000000000000001: "-5e-324",
		0x7fefffffffffffff: "1.7976931348623157e+308", 0xffefffffffffffff: "-1.7976931348623157e+308",
		0x4340000000000000: "9007199254740992", 0xc340000000000000: "-9007199254740992",
		0x4430000000000000: "295147905179352830000",
		0x44b52d02c7e14af5: "9.999999999999997e+22", 0x44b52d02c7e14af6: "1e+23", 0x44b52d02c7e14af7: "1.0000000000000001e+23",
		0x444b1ae4d6e2ef4e: "999999999999999700000", 0x444b1ae4d6e2ef4f: "999999999999999900000", 0x444b1ae4d6e2ef50: "1e+21",
		0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7", 0x3eb0c6f7a0b5ed8d: "0.000001",
		0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325",
		0x41b3de4355555555: "333333333.3333333", 0x41b3de4355555556: "333333333.3333334",
		0x41b3de4355555557: "333333333.33333343", 0xbecbf647612f3696: "-0.0000033333333333333333",
		0x43143ff3c1cb0959: "1424953923781206.2",
	}
	for bits, want := range vectors {
		input := strconv.FormatFloat(math.Float64frombits(bits), 'e', -1, 64)
		got, err := JSON([]byte(input))
		if err != nil || string(got) != want {
			t.Errorf("%016x (%s) = %s, %v, want %s", bits, input, got, err, want)
		}
	}
	// The RFC's own example of a whole document, and its order of property names,
	// which is by UTF-16 code units and not by bytes.
	for _, tc := range []struct{ input, want string }{
		{`{"numbers":[333333333.33333329,1E+30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000f\nA'B\"\\\\\"/","literals":[null,true,false]}`,
			`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`},
		{`{"\u20ac":"euro","\r":"CR","\ufb33":"Hebrew","1":"One","😀":"Emoji","\u0080":"Control","ö":"Latin"}`,
			"{\"\\r\":\"CR\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin\",\"€\":\"euro\",\"😀\":\"Emoji\",\"דּ\":\"Hebrew\"}"},
	} {
		got, err := JSON([]byte(tc.input))
		if err != nil || string(got) != tc.want {
			t.Errorf("%s = %s, %v, want %s", tc.input, got, err, tc.want)
		}
	}
	for _, input := range []string{`{"x":1,"\u0078":2}`, `"\ud800"`, `"\udc00"`, "\"\xff\"", `1e400`, `NaN`, `Infinity`, `0 0`, `0 /`, `[0,`} {
		if _, err := JSON([]byte(input)); err == nil {
			t.Errorf("accepted invalid JCS input %q", input)
		}
	}
}
