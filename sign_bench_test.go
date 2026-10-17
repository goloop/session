package session

import "testing"

func BenchmarkVerifyCookie(b *testing.B) {
	m := New(make([]byte, 32))
	token := m.sign([]byte(`{"id":"example","sub":"user","val":{"key":"value"}}`))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.unsign(token); err != nil {
			b.Fatal(err)
		}
	}
}
