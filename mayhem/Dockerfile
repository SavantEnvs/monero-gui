# syntax=docker/dockerfile:1.7
#
# Commit image for monero-gui. The fuzz targets build the repo's own untrusted-input parsers
# standalone (zxcvbn, the OpenPGP update-signature parser, the QR decoder over quirc); the test
# suite is upstream's own: the full GUI (with the `monero` wallet core) built with QML_TESTS=ON,
# run headless with --test-qml, exactly as upstream's ci/gh-actions/gui build-ubuntu job does.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# The apt dependency list of upstream's build-ubuntu CI job (.github/workflows/build.yml), minus
# graphviz/doxygen (docs only): monero's (boost, unbound, ssl, zmq, sodium, hidapi, protobuf ...),
# libgcrypt (openpgp) and the Qt6 / QML modules the GUI and its QML tests need.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        build-essential cmake ninja-build libboost-all-dev libunbound-dev pkg-config libssl-dev \
        libzmq3-dev libsodium-dev libhidapi-dev libnorm-dev libusb-1.0-0-dev libpgm-dev \
        libprotobuf-dev protobuf-compiler libgcrypt20-dev libgpg-error-dev \
        qt6-base-dev qt6-declarative-dev qt6-svg-dev qt6-tools-dev qt6-tools-dev-tools \
        qml6-module-qtcore qml6-module-qtqml qml6-module-qtqml-models qml6-module-qtquick \
        qml6-module-qtquick-controls qml6-module-qtquick-dialogs qml6-module-qtquick-effects \
        qml6-module-qtquick-layouts qml6-module-qtquick-shapes qml6-module-qtquick-window \
        qml6-module-qt-labs-folderlistmodel qml6-module-qt-labs-platform qml6-module-qttest \
 && rm -rf /var/lib/apt/lists/*

# The two git submodules, pinned to the gitlinks of this commit (SPEC §6.2 item 19) so the build
# never touches the network:
#  - external/quirc @ f2e4271a (QR decoder library; build.sh compiles it with the fuzz flags)
#  - monero @ 618450bc with its own submodules at their gitlinks (randomx, rapidjson, supercop,
#    trezor-common). The fuzz targets use only two header-only epee files from it; the QML-test
#    build of the GUI compiles the whole tree (build.sh copies it into the empty ./monero).
ARG QUIRC_COMMIT=f2e4271ae43a15d9263704e07bc86cba5697d74d
ARG QUIRC_SHA256=b8c3d3a3a6644395f9187951aba0cba7b1503566924b38c2a26c285b4686eee7
ARG MONERO_COMMIT=618450bc6b3c9fc87f82156c9b6153f6af00b814
RUN d=/opt/toolchains/deps/quirc-${QUIRC_COMMIT} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/quirc.tgz https://github.com/dlbeer/quirc/archive/${QUIRC_COMMIT}.tar.gz \
 && echo "${QUIRC_SHA256}  /tmp/quirc.tgz" | sha256sum -c - \
 && tar -xzf /tmp/quirc.tgz --strip-components=1 -C "$d/src" && rm /tmp/quirc.tgz \
 && ln -sfn "$d" /opt/toolchains/deps/quirc \
 && e=/opt/toolchains/deps/epee-${MONERO_COMMIT} && mkdir -p "$e/include" \
 && base=https://raw.githubusercontent.com/monero-project/monero/${MONERO_COMMIT} \
 && curl -fsSL -o "$e/include/span.h" "$base/contrib/epee/include/span.h" \
 && curl -fsSL -o "$e/include/string_coding.h" "$base/contrib/epee/include/string_coding.h" \
 && printf '%s  %s\n' \
      0188fefc60b71b46b050e4d2f2f03a839724bc4080e4d7c90b5e011ddc86c370 "$e/include/span.h" \
      73d39726980fcce023fe8950241299a38d013bcd1e8b54e82a601b493ca52c81 "$e/include/string_coding.h" \
    | sha256sum -c - \
 && ln -sfn "$e" /opt/toolchains/deps/epee \
 && chmod -R a+rX /opt/toolchains/deps
ARG MONERO_SHA256=830daf25437e9e97f6f41241a9cda646e1224519ff4c97c031d00419e90f4784
RUN set -e; m=/opt/toolchains/deps/monero-618450bc6b3c9fc87f82156c9b6153f6af00b814; mkdir -p "$m/src"; \
    fetch() { curl -fsSL -o /tmp/dep.tgz "https://github.com/$1/archive/$2.tar.gz"; \
              echo "$3  /tmp/dep.tgz" | sha256sum -c -; mkdir -p "$4"; \
              tar -xzf /tmp/dep.tgz --strip-components=1 -C "$4"; rm /tmp/dep.tgz; }; \
    fetch monero-project/monero 618450bc6b3c9fc87f82156c9b6153f6af00b814 ${MONERO_SHA256} "$m/src"; \
    fetch tevador/RandomX 12f2c2ffe2108d6cf54c391fee33c8bc3646cdab 887513a538044c50ad0fb8a486c584704ddd7d533d9093731dd4dc3109ab16cd "$m/src/external/randomx"; \
    fetch Tencent/rapidjson 129d19ba7f496df5e33658527a7158c79b99c21c 44b007d419ac21b6affec58991e865ee572346ead19b73cf1c3e4e11c7a81273 "$m/src/external/rapidjson"; \
    fetch monero-project/supercop 7934c2ee48ec167e2bd8b2b049f8e1c99d757b7e 9d56a9f097ef56e3bc676ed89f50790f4972b9c9663c111481b5c662b6aeb006 "$m/src/external/supercop"; \
    fetch trezor/trezor-common bff7fdfe436c727982cc553bdfb29a9021b423b0 951f4df9dfb2466698e0b0a1b52ec27e4d6f13538ff22f1d6c0ae87f9d07c1b6 "$m/src/external/trezor-common"; \
    ln -sfn "$m" /opt/toolchains/deps/monero; chmod -R a+rX "$m"

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
