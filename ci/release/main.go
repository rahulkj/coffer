// Command release builds the release artifacts: one tarball per platform,
// plus a SHA256SUMS file, all byte-for-byte reproducible.
//
// # Why this is a Go program and not a shell loop
//
// A Homebrew formula carries a literal sha256 for the tarball it downloads.
// That checksum has to match the artifact the release actually publishes, and
// the release is built by CI on a different machine from the one that wrote
// the formula. That only works if the build is reproducible, and a shell loop
// with `tar` is not:
//
//   - tar records each file's mtime, so two runs a minute apart differ.
//   - GNU tar and BSD tar disagree about member ordering, about which
//     extended headers to emit, and about whether `--owner=0` also clears the
//     user name.
//   - gzip records an mtime too, unless `-n` is passed, and BSD gzip and GNU
//     gzip do not both default to it.
//
// So the archive is written here, with a fixed timestamp, fixed numeric
// ownership, a fixed member order and no gzip header metadata. `make dist` and
// the release job run this same program, which is what makes a locally-built
// tarball and a CI-built one the same bytes — and therefore what makes the
// checksum in Formula/coffer.rb a fact rather than a hope.
//
// # Reproducible, with one honest caveat
//
// The binaries are built with -trimpath and -buildvcs=false so nothing about
// the building machine leaks in, and the version is stamped through -ldflags
// rather than read from the environment. The remaining dependency is the Go
// toolchain: a different patch release can produce different bytes. That is
// why the formula downloads the published tarball instead of building from
// source — and a mismatch, if the toolchain moved, is Homebrew saying "this
// is not the artifact the formula describes", which is the correct failure.
// It is loud, not silent.
//
// Usage:
//
//	go run ./ci/release -version v1.2.3
//	go run ./ci/release -version v1.2.3 -out dist
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// targets are the platforms a release ships.
//
// Both binaries, not just the CLI: `cofferd` is how someone runs their own
// server, and a tarball with a client and no server sends a reader to the
// source tree instead.
//
// No Windows. keyring uses POSIX terminal control and SIGTERM handling, and
// shipping a platform nobody has run `make smoke` on is the one thing this
// project does not do — the same reason the deploy workflow boots the binary
// it just pushed instead of trusting the manifest.
var targets = []struct{ goos, goarch string }{
	{"darwin", "arm64"},
	{"darwin", "amd64"},
	{"linux", "arm64"},
	{"linux", "amd64"},
}

// binaries, in archive order: fixed so the member order never varies, and
// alphabetical so it reads like it was deliberate.
var binaries = []string{"cofferd", "keyring"}

// epoch is the modification time stamped on every archive member.
//
// The Unix epoch itself, not "now". A tar member dated today means the
// archive changes every time it is built, which defeats the entire exercise.
var epoch = time.Unix(0, 0).UTC()

func main() {
	version := flagString("version", "")
	if version == "" {
		fail("-version is required (e.g. -version v1.2.3)")
	}
	outDir := flagString("out", "dist")

	// The version reaches the linker explicitly rather than being read from
	// the environment, so the value in a binary, the value in a filename and
	// the value in the release title are the same string by construction.
	ldflags := "-s -w -X main.version=" + version +
		" -X github.com/rahulkj/coffer/internal/cli.version=" + version

	// Homebrew formulae version without the leading v, so the asset names
	// drop it too. The tag keeps it; the artifact does not.
	slug := strings.TrimPrefix(version, "v")
	if slug == "" {
		fail("-version %q has nothing after the v", version)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fail("create %s: %v", outDir, err)
	}

	var sums []string
	for _, target := range targets {
		name := fmt.Sprintf("coffer_%s_%s_%s", slug, target.goos, target.goarch)
		digest, err := buildTarget(target, name, ldflags, outDir)
		if err != nil {
			fail("%s/%s: %v", target.goos, target.goarch, err)
		}
		sums = append(sums, digest+"  "+name+".tar.gz")
		// The digest goes to stdout as well as into SHA256SUMS: the release
		// job captures it for the release notes, so nobody has to open an
		// attachment to find the checksums.
		fmt.Printf("%s  %s.tar.gz\n", digest, name)
	}

	sort.Strings(sums)
	sumsFile := filepath.Join(outDir, "SHA256SUMS")
	if err := os.WriteFile(sumsFile, []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		fail("write %s: %v", sumsFile, err)
	}
	fmt.Fprintf(os.Stderr, "✓ wrote %s\n", sumsFile)
}

// buildTarget cross-compiles both binaries and packs them into one tarball,
// returning its sha256.
func buildTarget(target struct{ goos, goarch string }, name, ldflags, outDir string) (string, error) {
	stage, err := os.MkdirTemp("", "coffer-release-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)

	for _, bin := range binaries {
		cmd := exec.Command("go", "build",
			"-trimpath",
			// Without this the binary embeds the VCS revision and the dirty
			// state of the tree, so a build from a checkout and a build from
			// the tarball CI downloaded are different files and the checksum
			// can never match.
			"-buildvcs=false",
			"-ldflags", ldflags,
			"-o", filepath.Join(stage, bin), "./cmd/"+bin)
		// CGO off for the reason the Dockerfile turns it off: a cgo binary
		// needs a C toolchain per platform, and cross-compiling arm64 from an
		// amd64 runner with one does not work.
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+target.goos, "GOARCH="+target.goarch)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("build %s: %w", bin, err)
		}
	}

	var buf bytes.Buffer
	if err := writeArchive(&buf, name, stage); err != nil {
		return "", err
	}
	path := filepath.Join(outDir, name+".tar.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// writeArchive packs a directory into a gzipped tar with nothing about the
// building machine in it.
func writeArchive(out *bytes.Buffer, root, dir string) error {
	// Compression level pinned for the same reason the timestamp is: the
	// default is a constant today, and a future default change would
	// silently invalidate every published checksum.
	gz, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)

	for _, bin := range binaries {
		body, err := os.ReadFile(filepath.Join(dir, bin))
		if err != nil {
			return fmt.Errorf("read %s: %w", bin, err)
		}
		header := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     root + "/" + bin,
			Size:     int64(len(body)),
			Mode:     0o755,
			// Everything below is the fixed part: the epoch, numeric
			// ownership with no user names (a name would tie the archive to
			// whoever built it), and USTAR so no extended headers appear.
			ModTime: epoch,
			Uid:     0,
			Gid:     0,
			Uname:   "",
			Gname:   "",
			Format:  tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(body); err != nil {
			return err
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// flagString reads `-name value` or `--name value`.
func flagString(name, def string) string {
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "-"+name || os.Args[i] == "--"+name {
			if i+1 >= len(os.Args) {
				fail("-%s needs a value", name)
			}
			return os.Args[i+1]
		}
	}
	return def
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "✗ "+format+"\n", args...)
	os.Exit(1)
}
