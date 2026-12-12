# Homebrew formula for Coffer.
#
#     brew install rahulkj/coffer
#
# # It must be a TAP, and on Homebrew 7 that is not optional
#
# Homebrew 7 removed URL and local-path installs for formulae:
#
#   brew install https://…/Formula/coffer.rb
#     -> Error: Homebrew requires formulae to be in a tap, rejecting: …
#   brew install --formula https://…/Formula/coffer.rb
#     -> Warning: No available formula with the name "coffer".
#        Did you mean colfer, coder or cifer?
#
# The second message is the one that wastes an afternoon: it names neither the
# URL nor this repository, and it is the `--formula` flag that turns a URL
# into a formula NAME to be searched for in the taps. Homebrew 4 and earlier
# accepted a bare URL.
#
# So, to use this file:
#
#   brew tap-new rahulkj/coffer        # creates homebrew-coffer
#   cp Formula/coffer.rb "$(brew --repository rahulkj/coffer)/Formula/"
#   brew install rahulkj/coffer
#
# # Why this repository is not itself the tap
#
# Homebrew only looks for formulae in a repository named `homebrew-<name>`, so
# serving this file from `rahulkj/coffer` means mirroring or renaming. A tap is
# also a second repository to keep in step with this one, and the failure mode
# of a stale tap is a formula that installs an old binary with no error — for a
# tool whose whole job is fetching credentials, not a small thing. Pinning
# `version` and the four sha256 values here is what makes a stale tap visible:
# `brew upgrade` says what it is moving from and to.
#
# The sha256 values below are the published release artifacts. They are
# reproducible: `make dist VERSION=v1.0.0` on any machine produces the same
# bytes CI did, because ci/release pins the archive timestamp, ownership and
# member order and builds with -trimpath -buildvcs=false. So a checksum
# mismatch here means the artifact is not the one this formula describes —
# which is Homebrew refusing to install something unexpected, and the correct
# outcome.
#
# Two things must both be true for `brew install` to work, and they are
# independent:
#
#   1. The formulae must be served from a TAP (Homebrew 7 requirement — see
#      the top of this file).
#   2. This repository must be PUBLIC. While it is private, GitHub returns 404
#      for an unauthenticated request to the formula AND to these tarballs,
#      and Homebrew does not authenticate. The 404 body is the nine-byte string
#      "Not Found", which reads like a corrupt download rather than a
#      permission problem.
#
# Until the repository is public, install by hand:
#
#     gh release download v1.0.0 \
#       --pattern coffer_1.0.0_darwin_arm64.tar.gz --pattern SHA256SUMS
#     shasum -a 256 -c SHA256SUMS --ignore-missing
#     tar xzf coffer_1.0.0_darwin_arm64.tar.gz
#     sudo install -m 0755 coffer_1.0.0_darwin_arm64/keyring /usr/local/bin/
class Coffer < Formula
  desc "Encrypted secrets store: cofferd server, keyring CLI"
  homepage "https://github.com/rahulkj/coffer"
  version "1.3.1"
  license "LicenseRef-License"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_darwin_arm64.tar.gz"
      sha256 "cff6f985624d38ed2769dc7db762136777322a3dc67489395eb37dfe31ae8332"
    else
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_darwin_amd64.tar.gz"
      sha256 "b13a23767595f187d91de1044777015be15640d3fca4702f54ba8d0b793f5fd2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_linux_arm64.tar.gz"
      sha256 "e54eb552764680913ac55750c1d74d58d0999fa7332e202e1bb01cc87860d8d9"
    else
      url "https://github.com/rahulkj/coffer/releases/download/v#{version}/coffer_#{version}_linux_amd64.tar.gz"
      sha256 "66f1b901af86308d322c37ad0a3c0b95dab9ccea2466aaf99d16053b43ae75b6"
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
