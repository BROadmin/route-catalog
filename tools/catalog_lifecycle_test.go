package routes

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCatalogLifecycle(t *testing.T) {
	file := os.Getenv("BAT_FIXTURE")
	if file == "" {
		file = "/payload/bro42-fixture.zip"
	}
	archive, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	edition := map[string]map[string][]byte{"before": {}, "after": {}}
	for _, entry := range archive.File {
		label, name, ok := strings.Cut(entry.Name, "/")
		if !ok || edition[label] == nil {
			t.Fatal("invalid fixture entry")
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		edition[label][name] = data
	}
	before, after := edition["before"], edition["after"]
	oldManifest, err := validatePublicManifest(before["manifest.json"])
	if err != nil {
		t.Fatal(err)
	}
	newManifest, err := validatePublicManifest(after["manifest.json"])
	if err != nil {
		t.Fatal(err)
	}
	if len(oldManifest.Services) != approvedBATCount || len(newManifest.Services) != approvedBATCount {
		t.Fatal("bad publication roster")
	}
	ctx := context.Background()
	for _, id := range strings.Fields(approvedInternationalBAT + " " + approvedRussianBAT) {
		t.Run(id, func(t *testing.T) {
			env, fixture := newPublicCatalogFixture(t)
			cfg, ok := env.e.routesConfig()
			if !ok {
				t.Fatal("missing route configuration")
			}
			cfg["maxStaticRoutes"] = 10000
			if err := writeObj(env.e.configFile(), cfg); err != nil {
				t.Fatal(err)
			}
			initial := env.r.running()
			query := "?bundleId=" + id
			expect := func(profile publicService, files map[string][]byte) []string {
				t.Helper()
				source := profile.source()
				var routes []string
				for _, ref := range source.Files {
					data := files[source.publicFilePath(ref)]
					parsed := parseBat(data, true, 0)
					if parsed.ErrorCount > 0 || len(parsed.Routes) == 0 || len(data) != ref.Size || sha256Hex(data) != ref.SHA256 {
						t.Fatalf("bad published file %s", ref.Name)
					}
					routes = append(routes, parsed.Routes...)
				}
				unique := sortedUnique(routes)
				if len(unique) != len(routes) {
					t.Fatal("duplicated published route")
				}
				return unique
			}
			verify := func(want []string) {
				t.Helper()
				running := env.r.running()
				saved, err := env.r.StartupConfig(ctx)
				if err != nil || !slices.Equal(running, saved) {
					t.Fatal("active configuration was not saved")
				}
				var got []string
				for _, route := range parseRunningConfig(running).Routes {
					if route.Interface == "Proxy0" && route.Known {
						got = append(got, route.Destination)
					}
				}
				if !slices.Equal(sortedUnique(got), want) || len(got) != len(want) {
					t.Fatalf("expected %d native routes, found %d", len(want), len(got))
				}
			}
			publish := func(manifest publicManifest, files map[string][]byte, mirror bool) {
				t.Helper()
				fixture.mu.Lock()
				fixture.files = files
				for _, row := range manifest.Services {
					source := row.source()
					for _, ref := range source.Files {
						fixture.siteFailures[source.publicFilePath(ref)] = mirror
					}
				}
				fixture.mu.Unlock()
				env.e.published.siteRetry.Store(0)
				if _, _, _, err := env.e.refreshListings(ctx); err != nil {
					t.Fatal(err)
				}
				if env.e.publicListing().Version != manifest.Version {
					t.Fatal("unexpected manifest version")
				}
			}
			oldRow, newRow := oldManifest.service(id), newManifest.service(id)
			oldExpected, newExpected := expect(oldRow, before), expect(newRow, after)
			isChanged := !slices.Equal(oldExpected, newExpected)
			for _, old := range oldExpected {
				if !slices.Contains(newExpected, old) {
					t.Fatalf("existing route removed: %s", old)
				}
			}
			install := func(want, current []string) {
				t.Helper()
				res := env.mustOK(env.post("/api/routes/check.cgi" + query))
				if got := intOr(res["routeCount"], -1); got != len(want) {
					t.Fatalf("checked route count %d want %d", got, len(want))
				}
				env.mustOK(env.post("/api/routes/download.cgi" + query))
				res = env.mustOK(env.post("/api/routes/verify.cgi" + query))
				if sub(res, "verifyResult")["success"] != true {
					t.Fatal("route verification unsuccessful")
				}
				verify(current)
				env.exportBundle(id)
				verify(want)
			}
			publish(oldManifest, before, false)
			install(oldExpected, nil)
			publish(newManifest, after, true)
			if isChanged {
				install(newExpected, oldExpected)
			} else {
				res := env.mustOK(env.post("/api/routes/check.cgi" + query))
				if intOr(res["routeCount"], -1) != len(newExpected) {
					t.Fatal("unchanged card count changed")
				}
				verify(newExpected)
			}
			newSource := newRow.source()
			for _, ref := range newSource.Files {
				if fixture.requests["mirror/"+newSource.publicFilePath(ref)] == 0 {
					t.Fatal("published BAT part not checked on mirror")
				}
			}
			publish(newManifest, after, false)
			res := env.mustOK(env.post("/api/routes/check.cgi" + query))
			if intOr(res["routeCount"], -1) != len(newExpected) {
				t.Fatal("primary count")
			}
			verify(newExpected)
			token := env.preflightToken(id, "delete")
			env.mustOK(env.post("/api/routes/delete.cgi" + query + "&preflightToken=" + token))
			verify(nil)
			if !slices.Equal(env.r.running(), initial) {
				t.Fatal("baseline was not restored")
			}
			t.Log(fmt.Sprintf("WIDTH_CARD_PASS %s %d -> %d parts=%d", id, len(oldExpected), len(newExpected), len(newSource.Files)))
		})
	}
}
