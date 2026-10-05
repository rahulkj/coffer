# Homebrew formula for Coffer.
#
#     brew install --formula https://raw.githubusercontent.com/rahulkj/coffer/main/Formula/coffer.rb
#
# Installing from a URL rather than a tap is a deliberate choice, not a
# shortcut. A tap means a second repository to keep in step with this one, and
# the failure mode of a stale tap is a formula that installs an old binary
# with no error — which for a tool whose whole job is fetching credentials is
# not a small thing. Pointing brew at the file in the tag you want removes
# that whole class of problem:
#
#     # a specific release
#     brew install --formula https://raw.githubusercontent.com/rahulkj/coffer/v1.0.0/Formula/coffer.rb
#
# To make `brew install` work without a URL, create a tap that symlinks this
# file — `brew tap-new rahulkj/coffer` in a repository named
# `homebrew-coffer` — and then `brew install rahulkj/coffer`.
#
# The sha256 values below are the published release artifacts. They are
# reproducible: `make dist VERSION=v1.0.0` on any machine produces the same
# bytes CI did, because ci/release pins the archive timestamp, ownership and
# member order and builds with -trimpath -buildvcs=false. So a checksum
# mismatch here means the artifact is not the one this formula describes —
# which is Homebrew refusing to install something unexpected, and the correct
# outcome.
#
# NOTE: while this repository is private, `brew install` cannot fetch these
# URLs — GitHub returns 404 for an unauthenticated download, and Homebrew
# follows it. Verify a private release with:
#
#     gh release download v1.0.0 --pattern SHA256SUMS
#     shasum -a 256 -c SHA256SUMS --ignore-missing
#
# Everything here works unchanged once the repository is public.
class Coffer < Formula
  desc "Encrypted secrets store: cofferd server, keyring CLI"
  homepage "https://github.com/rahulkj/coffer"
  version "1.0.0"
  license "LicenseRef-License"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_darwin_arm64.tar.gz"
      sha256 "169bb41caa5bfc093331fd5c04747330d96a150c6507a74e9f5d3456f11de861"
    else
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_darwin_amd64.tar.gz"
      sha256 "cabcd960dbbd253bcd2fc9c64f71ad7c2c79a3b3db7eb60d403bfa4b6166d369"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_linux_arm64.tar.gz"
      sha256 "185c8867e6e4c089c2422cfc46d1cd0fa2b3d70f7555d61c215d2b4465e4ac90"
    else
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_linux_amd64.tar.gz"
      sha256 "9ce5ed6ce5ad89fb1d446c83e3fdb595bd34420f21cb3a0abfd960c1129e1169"
    end
  end

  # Both binaries: keyring is the client, cofferd runs the server. Installing
  # the server too means someone who wants their own Coffer does not have to
  # build from source to get it.
  def install
    bin.install "keyring"
    bin.install "cofferd"
  end

  # `brew test` must not need a running server or a master key, so this
  # exercises the two things that are true about every build: the version is
  # stamped, and the CLI can generate a credential with no session, no network
  # and no Coffer. A formula whose test needed a database would be a test that
  # got skipped, which is worse than no test.
  test do
    assert_match version.to_s, shell_output("#{bin}/keyring --version")

    generated = shell_output("#{bin}/keyring passgen --length 32").strip
    assert_equal 32, generated.length
    assert_match(/\A[0-9A-Za-z_-]+\z/, generated)

    assert_equal version.to_s,
                 shell_output("#{bin}/cofferd -version").strip.delete_prefix("v")
  end
end