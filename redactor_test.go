package piiscan

import (
	"strings"
	"testing"

	"lazuli.dev/runtime/lazuli/observability"
)

func TestInitRegistersRichRedactor(t *testing.T) {
	if _, ok := observability.Active().(*RichRedactor); !ok {
		t.Fatalf("active redactor = %T, want *RichRedactor", observability.Active())
	}
}

func TestRichRedactorGoldenPatterns(t *testing.T) {
	tests := []struct {
		name string
		in   string
		mask string
		leak string
	}{
		{"cpf", "cpf 123.456.789-10", "***.***.***-**", "123.456.789-10"},
		{"cnpj", "cnpj 12.345.678/0001-90", "**.***.***/****-**", "12.345.678/0001-90"},
		{"email", "email user@example.com", "***@***.***", "user@example.com"},
		{"br_phone", "phone (11) 99999-9999", "+** *** *** ****", "99999-9999"},
		{"intl_phone", "phone +1 212-555-0199", "+** *** *** ****", "212-555-0199"},
		{"credit_card", "card 4242 4242 4242 4242", "**** **** **** ****", "4242 4242"},
		{"iban", "iban DE89370400440532013000", "**** **** **** **** ****", "DE89370400440532013000"},
		{"ssn", "ssn 123-45-6789", "***-**-****", "123-45-6789"},
		{
			"jwt",
			"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			"***.***.***",
			"eyJhbGciOiJIUzI1NiJ9",
		},
		{"api_key", "api_key=sk_live_1234567890abcdef", "api_key=***", "sk_live_1234567890abcdef"},
		{"ipv4", "ip 192.168.10.20", "***.***.***.***", "192.168.10.20"},
		{"ipv6", "ip 2001:0db8:85a3:0000:0000:8a2e:0370:7334", "****:****:****", "2001:0db8"},
	}

	redactor := &RichRedactor{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := redactor.Redact(tt.in)
			if !strings.Contains(out, tt.mask) || strings.Contains(out, tt.leak) {
				t.Fatalf("redaction failed: %q", out)
			}
		})
	}
}
