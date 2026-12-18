package lsm

import (
	"slices"
	"testing"
)

func TestDebHyprlandFiles(t *testing.T) {
	row := debRowNamed(t, "snitch-hyprland")
	fields := controlFields(t, repoText(t, controlInstalledFrom(t, row)))
	if fields["Depends"] != "snitch (= (injected by the deb assembly))" || fields["Suggests"] != "waybar, foot" || fields["Architecture"] != "all" {
		t.Fatal(fields)
	}
	if got := debianPaths(t, row); !slices.Equal(got, []string{"DEBIAN", "DEBIAN/control"}) {
		t.Fatal(got)
	}
	got := treePayload(t, row)
	want := []string{"usr/share/doc/snitch-hyprland/copyright", "usr/share/doc/snitch-hyprland/changelog.Debian.gz", "usr/share/lintian/overrides/snitch-hyprland"}
	for _, name := range []string{"snitch.conf", "snitch.lua", "waybar-snitch.jsonc"} {
		dest := "usr/share/snitch/hyprland/" + name
		words := installWords(t, row, "/pkg/"+dest)
		if words[2] != "0644" || words[3] != "/src/packaging/hyprland/"+name {
			t.Fatal(words)
		}
		want = append(want, dest)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSmokeHyprland(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, `docker cp "/deb/$HYPRFILE" "$S:/hypr.deb"`, kdeGroupLine, `group "14 Hyprland package" "14-hyprland-package.sh"`, exampleGroupLine, lintianLoop)
	script := commands(smokeScript(t, "smokeHyprlandPackageScript"))
	inOrder(t, script, "dpkg -i /old.deb", "apt-get install --assume-yes /hypr.deb", "dpkg -P snitch", "dpkg -i /deb.deb", "dpkg -i /hypr.deb", "dpkg -i /kde.deb", "dpkg -r snitch-hyprland", "dpkg -P snitch-kde", "dpkg -P snitch")
	wants(t, "Hyprland smoke", script, "snitch.conf", "snitch.lua", "waybar-snitch.jsonc", "hl.window_rule", "windowrule {")
}
