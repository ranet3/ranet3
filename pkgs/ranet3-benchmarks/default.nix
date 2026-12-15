# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the test binary of each package of ranet3 that declares a benchmark, under tests at the package's path, and the sources
# it was compiled from, ranet3's under src and the wireguard copy's under wireguard, which pkgs/rabench3 runs and
# compares. The comparison builds the base from this file at the head, so both revisions are built alike even where the
# base predates a change of it
{
  ranet3,
  wireguard,
  writableTmpDirAsHomeHook,
}:

# two equal binaries are how a comparison knows nothing it times changed, so they hold no revision and no build ID, which
# hashes the binary as it is before it is stripped
(ranet3.override { revision = null; }).overrideAttrs (prev: {
  pname = "ranet3-benchmarks";
  nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
  buildPhase = ''
    runHook preBuild
    packages="$(grep -rl --include='*_test.go' '^func Benchmark' . | xargs dirname | sort -u)"
    if [ -z "$packages" ]; then
      echo "no package declares a benchmark" >&2
      exit 1
    fi
    for package in $packages; do
      package="''${package#./}"
      mkdir -p "tests/$package"
      go test -c -ldflags=-buildid= -o "tests/$package/benchmarks.test" "./$package"
    done
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp -r tests "$out/tests"
    ln -s ${prev.src} "$out/src"
    ln -s ${wireguard.src} "$out/wireguard"
    runHook postInstall
  '';
  meta = prev.meta // {
    platforms = [ "x86_64-linux" ];
  };
})
