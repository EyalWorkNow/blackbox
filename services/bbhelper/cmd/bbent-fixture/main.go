// Command bbent-fixture writes a small, valid, deterministic synthetic PDF (no personal
// data) used by the Enterprise demo. Same output bytes on every run.
//
//	bbent-fixture --out fixture.pdf
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
)

func build() []byte {
	content := "BT /F1 18 Tf 72 720 Td (BLACKBOX synthetic fixture SYN-PDF-0001) Tj ET\n" +
		"BT /F1 11 Tf 72 690 Td (Synthetic test document. Contains no personal data.) Tj ET\n" +
		"BT /F1 11 Tf 72 672 Td (Tenant: a1a1a1a1-0000-4000-8000-00000000000a  Classification: confidential) Tj ET\n"
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content),
		"<< /Title (BLACKBOX synthetic fixture) /Producer (bbent-fixture) >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

func main() {
	out := flag.String("out", "", "output path (must not exist)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: bbent-fixture --out file.pdf")
		os.Exit(2)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bbent-fixture:", err)
		os.Exit(2)
	}
	if _, err := f.Write(build()); err != nil {
		fmt.Fprintln(os.Stderr, "bbent-fixture:", err)
		os.Exit(2)
	}
	if err := f.Close(); err != nil {
		os.Exit(2)
	}
}
