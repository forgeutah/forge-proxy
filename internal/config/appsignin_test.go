package config

import "testing"

func TestParseAppSignInClients(t *testing.T) {
	got, err := parseAppSignInClients(" Forge BBS=forgebbs://signed-in ; Forge BBS iOS = dev.forgeut.bbs:/signed-in ;")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["Forge BBS"] != "forgebbs://signed-in" || got["Forge BBS iOS"] != "dev.forgeut.bbs:/signed-in" {
		t.Fatalf("got %v", got)
	}
}

func TestParseAppSignInClientsRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"nothing":                ";;",
		"no address":             "Forge BBS",
		"an empty address":       "Forge BBS=",
		"a web address":          "Forge BBS=https://bbs.forgeut.dev/signed-in",
		"a plain http address":   "Forge BBS=http://127.0.0.1:9999/",
		"script":                 "Forge BBS=javascript:alert(1)",
		"a query":                "Forge BBS=forgebbs://signed-in?x=1",
		"a fragment":             "Forge BBS=forgebbs://signed-in#x",
		"a user":                 "Forge BBS=forgebbs://me@signed-in",
		"no scheme":              "Forge BBS=signed-in",
		"markup in the name":     "<b>BBS</b>=forgebbs://signed-in",
		"the same name twice":    "Forge BBS=forgebbs://a;Forge BBS=forgebbs://b",
		"the same address twice": "One=forgebbs://signed-in;Two=forgebbs://signed-in",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseAppSignInClients(raw); err == nil {
				t.Fatalf("accepted as %v", got)
			}
		})
	}
}
