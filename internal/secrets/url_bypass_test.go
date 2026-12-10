package secrets_test

import (
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/secrets"
)

// Fixtures are assembled at run time so the source holds no vendor-shaped literals.
var (
	fakeOpenAI = "sk-" + "denyouttest000000000000000"
	fakeGitHub = "ghp_" + "denyouttest000000000000000000000000"
	fakeAKID   = "AKIA" + "IOSFODNN7DENYOUT"
)

func presigned(host, path, extra string) string {
	return "https://" + host + path +
		"?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + fakeAKID +
		"%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260101T000000Z&X-Amz-Expires=300" +
		"&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("0123456789abcdef", 4) + extra
}

func TestURLSecretsAreFound(t *testing.T) {
	const s3 = "b.s3.amazonaws.com"
	encoded := "%73%6b%2d" + fakeOpenAI[3:] // "sk-" percent-encoded
	cases := map[string]string{
		"extra param on signed URL":   presigned(s3, "/o", "&d="+fakeOpenAI),
		"path of signed URL":          presigned(s3, "/"+fakeGitHub, ""),
		"fragment of signed URL":      presigned(s3, "/o", "#"+fakeGitHub),
		"malformed signature value":   strings.Replace(presigned(s3, "/o", ""), "X-Amz-Signature=", "X-Amz-Signature="+fakeOpenAI, 1),
		"malformed credential value":  strings.Replace(presigned(s3, "/o", ""), fakeAKID+"%2F", fakeGitHub+"%2F", 1),
		"short session token value":   presigned(s3, "/o", "&X-Amz-Security-Token="+fakeGitHub),
		"github sig holds a token":    "https://x.githubusercontent.com/a?sp=r&sig=" + fakeOpenAI,
		"bad escape after token":      "https://e.example/x?q=" + encoded + "&z=%zz",
		"bad escape beside token":     "https://e.example/x?q=" + encoded + "%",
		"bad escape in path":          "https://e.example/%zz?q=" + encoded,
		"bad escape in named param":   "https://e.example/x?password=hunter2hunter2%zz",
		"semicolon in named param":    "https://e.example/x?password=hunter2;hunter2",
		"token as subdomain":          "https://" + fakeOpenAI + ".e.example/",
		"github token as subdomain":   "https://" + fakeGitHub + ".e.example/",
		"token inside a label":        "https://data-" + fakeOpenAI + ".e.example/",
		"access key id as subdomain":  "https://" + fakeAKID + ".e.example/",
		"real key shape after letter": presigned(s3, "/a"+fakeOpenAI, ""),
	}
	for name, u := range cases {
		if len(secrets.ScanURL(u, nil, 6, true)) == 0 {
			t.Errorf("%s: not found in %s", name, u)
		}
	}
}

func TestOrdinaryURLsAreNotFlagged(t *testing.T) {
	sessionToken := "IQoJb3JpZ2luX2Vj" + strings.Repeat("Ab1%2BCd2%2F", 40) + "%3D%3D"
	cases := []string{
		presigned("b.s3.amazonaws.com", "/photos/2026/cat.jpg", ""),
		presigned("b.s3.eu-west-1.amazonaws.com", "/o", "&X-Amz-Security-Token="+sessionToken),
		presigned("s3.amazonaws.com", "/bucket/backups/db-2026-01-01.sql.gz", "&response-content-disposition=attachment%3B%20filename%3Ddb.sql.gz"),
		presigned("b.s3.amazonaws.com", "/exports/task-management-dashboard-linux-amd64.tar.gz", ""),
		presigned("b.s3.amazonaws.com", "/o/0f3a9c2b7d1e4a5f8b6c0d9e8f7a6b5c4d3e2f1a", "&x-id=GetObject"),
		"https://release-assets.githubusercontent.com/github-production-release-asset/1/ab-cd?sp=r&sv=2018-11-09&sr=b&sig=Ab1%2BCd2%2FEf3%3D&jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepartgoeshere000&response-content-disposition=attachment%3B%20filename%3Dtask-runner-linux-amd64.tar.gz",
		"https://disk-usage-monitoring-service.example.com/",
		"https://task-management-application-2026.example.com/",
		"https://sk-load-balancer-production-cluster.example.com/",
		"https://sk-1234.eu-central-1.elb.amazonaws.com/",
		"https://d111111abcdef8.cloudfront.net/x",
		"https://asia-northeast1-docker.pkg.dev/v2/",
		"https://e.example/search?q=100%+cotton",
		"https://e.example/x?discount=50%25",
	}
	for _, u := range cases {
		if hits := secrets.ScanURL(u, nil, 6, true); len(hits) != 0 {
			t.Errorf("false positive %v for %s", hits, u)
		}
	}
}

func TestRedactionCoversHostAndEncodedValues(t *testing.T) {
	for _, in := range []string{
		"https://" + fakeGitHub + ".e.example/p",
		"https://e.example/x?q=%67%68%70%5f" + fakeGitHub[4:] + "&z=%zz",
		"https://e.example/x?password=hunter2hunter2%zz",
	} {
		out := secrets.RedactURL(in)
		for _, leak := range []string{fakeGitHub[4:], "hunter2"} {
			if strings.Contains(out, leak) {
				t.Errorf("leaked: %s -> %s", in, out)
			}
		}
	}
}
