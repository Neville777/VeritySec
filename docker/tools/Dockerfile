# VeritySec tool sandbox image.
# Default build covers ~60 of the tool recipes (~2.5 GB):
#   docker build -t veritysec-tools:latest docker/tools
# Heavy extras (metasploit/msfvenom, Ghidra/analyzeHeadless, +~1.5 GB):
#   docker build --build-arg WITH_HEAVY=true -t veritysec-tools:latest docker/tools

# ---- Stage 1: Go tools (pinned where recipe flags depend on the CLI) ----
FROM golang:1.25-bookworm AS gobuild
ENV CGO_ENABLED=1 GOBIN=/out
RUN go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.6
RUN go install github.com/hahwul/dalfox/v2@v2.9.2
RUN go install github.com/lc/gau/v2/cmd/gau@v2.2.3
RUN go install github.com/tomnomnom/waybackurls@v0.1.0
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.2.9
# Best-effort extras: a failure here must not break the build.
RUN go install github.com/owasp-amass/amass/v4/cmd/amass@latest || echo "WARN: amass skipped"
RUN go install github.com/shadow1ng/fscan@latest || echo "WARN: fscan skipped"
RUN go install github.com/tenable/terrascan/cmd/terrascan@latest || echo "WARN: terrascan skipped"
RUN go install github.com/jaeles-project/jaeles@latest || echo "WARN: jaeles skipped"
RUN go install github.com/aquasecurity/kube-bench@v0.10.7 || echo "WARN: kube-bench skipped"

# ---- Stage 2: prebuilt release binaries that Debian does not package ----
FROM debian:bookworm-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar gzip unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN curl -fsSL https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.tar.gz \
      | tar -xz -C /dl feroxbuster || echo "WARN: feroxbuster skipped"
RUN curl -fsSL -o rustscan.zip https://github.com/bee-san/RustScan/releases/latest/download/x86_64-linux-rustscan.tar.gz.zip \
    && unzip -q rustscan.zip && tar -xzf x86_64-linux-rustscan.tar.gz rustscan \
    || echo "WARN: rustscan skipped"
RUN curl -fsSL -o x8.gz https://github.com/Sh1Yo/x8/releases/latest/download/x86_64-linux-x8.gz \
    && gunzip -c x8.gz > /dl/x8 || echo "WARN: x8 skipped"
RUN curl -fsSL -o /dl/pwninit https://github.com/io12/pwninit/releases/latest/download/pwninit \
    || echo "WARN: pwninit skipped"
RUN curl -fsSL -o /dl/linpeas.sh https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh \
    || echo "WARN: linpeas skipped"
RUN set -e; TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/aquasecurity/trivy/releases/latest | sed 's#.*/tag/##'); \
    REL="trivy_${TAG#v}_Linux-64bit.deb"; \
    curl -fsSL -o trivy.deb "https://github.com/aquasecurity/trivy/releases/latest/download/$REL" \
    && dpkg-deb -x trivy.deb /dl/trivy \
    && cp /dl/trivy/usr/bin/trivy /dl/trivy-bin \
    && [ -s /dl/trivy-bin ] || echo "WARN: trivy skipped"
RUN set -e; TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/tenable/terrascan/releases/latest | sed 's#.*/tag/##'); \
    TA="terrascan_${TAG#v}_Linux_x86_64.tar.gz"; \
    curl -fsSL -o terrascan.tar.gz "https://github.com/tenable/terrascan/releases/latest/download/$TA" \
    && tar -xzf terrascan.tar.gz terrascan \
    && [ -s /dl/terrascan ] || echo "WARN: terrascan skipped"
# Placeholders keep the COPY lines from failing when a download was skipped.
RUN touch /dl/feroxbuster /dl/rustscan /dl/x8 /dl/pwninit /dl/linpeas.sh /dl/trivy-bin /dl/terrascan \
    && chmod +x /dl/feroxbuster /dl/rustscan /dl/x8 /dl/pwninit /dl/linpeas.sh /dl/trivy-bin /dl/terrascan

# ---- Stage 3: final image ----
FROM debian:bookworm-slim
ARG WITH_HEAVY=false

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl wget jq git unzip zip tar xz-utils gnupg \
        nmap masscan arp-scan nbtscan dnsenum fierce dnsutils whois netcat-openbsd openssl \
        sqlmap gobuster ffuf dirsearch wafw00f \
        hydra hashcat john smbmap \
        binwalk foremost libimage-exiftool-perl steghide \
        gdb binutils xxd file \
        checksec \
        python3 python3-venv python3-pip python3-dev pipx \
        golang-go \
        ruby ruby-dev build-essential pkg-config libssl-dev libmagic-dev libzip-dev \
        libpq-dev libpcap-dev libsqlite3-dev \
        meson ninja-build python3-bs4 python3-pycurl python3-lxml python3-future python3-yaml \
        nodejs npm \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Python tools in one venv; the app calls them as bare commands.
# Several of these are not published on PyPI, so they are installed from their repos.
# Create the venv with system site packages so apt-installed modules (requests,
# bs4, lxml, chardet, yaml) stay importable alongside the pip-installed tools.
RUN --mount=type=cache,target=/root/.cache/pip \
    python3 -m venv --system-site-packages /opt/tools/venv \
    && /opt/tools/venv/bin/pip install --upgrade pip wheel \
    && /opt/tools/venv/bin/pip install --no-cache-dir \
         'httpx[http2]' charset-normalizer requests beautifulsoup4 lxml PyYAML chardet \
         impacket ldap3 \
    && for p in arjun bloodhound ropper ROPgadget volatility3 scoutsuite kube-hunter \
                checkov prowler pacu \
                "git+https://github.com/Pennyw0rth/NetExec" \
                "git+https://github.com/devanshbatham/ParamSpider" \
                "git+https://github.com/swisskyrepo/GraphQLmap"; do \
         /opt/tools/venv/bin/pip install "$p" || echo "WARN: pip $p skipped"; \
       done \
    && mkdir -p /opt/tools/bin \
    && for c in arjun bloodhound-python ropper ROPgadget scout checkov prowler \
               pacu netexec nxc paramspider graphqlmap kube-hunter volatility3 vol; do \
         if [ -x "/opt/tools/venv/bin/$c" ]; then ln -sf "/opt/tools/venv/bin/$c" "/opt/tools/bin/$c"; fi; \
       done \
    && if [ -x /opt/tools/venv/bin/vol ]; then ln -sf /opt/tools/venv/bin/vol /opt/tools/bin/volatility3; fi

# Repos that ship a script but no packaging metadata.
RUN (git clone --depth 1 https://github.com/cddmp/enum4linux-ng.git /opt/enum4linux-ng \
      || git clone --depth 1 https://github.com/cddmp/enum4linux-ng.git /opt/enum4linux-ng) \
    && printf '#!/bin/sh\nexec /opt/tools/venv/bin/python3 /opt/enum4linux-ng/enum4linux-ng.py "$@"\n' > /opt/tools/bin/enum4linux-ng \
    && chmod +x /opt/tools/bin/enum4linux-ng \
    && chmod -R a+rX /opt/enum4linux-ng || echo "WARN: enum4linux-ng skipped"
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool \
    && printf '#!/bin/sh\nexec /opt/tools/venv/bin/python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /opt/tools/bin/jwt_tool \
    && chmod +x /opt/tools/bin/jwt_tool && chmod -R a+rX /opt/jwt_tool || echo "WARN: jwt_tool skipped"
RUN git clone --depth 1 https://github.com/epsylon/xsser.git /opt/xsser \
    && printf '#!/bin/sh\nexec /opt/tools/venv/bin/python3 /opt/xsser/xsser "$@"\n' > /opt/tools/bin/xsser \
    && chmod +x /opt/tools/bin/xsser && chmod -R a+rX /opt/xsser || echo "WARN: xsser skipped"
RUN git clone --depth 1 https://github.com/duo-labs/cloudmapper.git /opt/cloudmapper \
    && printf '#!/bin/sh\nexec /opt/tools/venv/bin/python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /opt/tools/bin/cloudmapper \
    && chmod +x /opt/tools/bin/cloudmapper && chmod -R a+rX /opt/cloudmapper || echo "WARN: cloudmapper skipped"

# Ruby tools (wpscan, zsteg, one_gadget) land in /usr/local/bin.
RUN gem install --no-document -n /usr/local/bin wpscan zsteg one_gadget \
    || echo "WARN: some gem tools skipped"

# Node-based Spectral (API schema linter).
RUN npm install -g --silent @stoplight/spectral-cli || echo "WARN: spectral skipped"

# nikto ships as a Perl tree; no Debian package.
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto && chmod -R a+rX /opt/nikto || echo "WARN: nikto skipped"

# radare2 (r2) from source; Debian bookworm has no package.
# `make install` copies real binaries into /usr/local, unlike sys/install.sh which
# leaves symlinks pointing into the build tree.
RUN git clone --depth 1 https://github.com/radareorg/radare2.git /tmp/radare2 \
    && cd /tmp/radare2 && ./configure --prefix=/usr/local >/dev/null \
    && make -j"$(nproc)" >/dev/null && make install >/dev/null \
    && ldconfig && cd / && rm -rf /tmp/radare2 \
    || echo "WARN: radare2 skipped"

# hashpump (hash length extension); the original bwall repo is gone, use the fork.
RUN git clone --depth 1 https://github.com/Phantomn/HashPump.git /tmp/hashpump \
    && cd /tmp/hashpump \
    && g++ -std=c++11 -O2 -o /usr/local/bin/hashpump \
         main.cpp Extender.cpp MD4ex.cpp MD5ex.cpp SHA1.cpp SHA256.cpp SHA512ex.cpp -lcrypto \
    && cd / && rm -rf /tmp/hashpump \
    || echo "WARN: hashpump skipped"

# dotdotpwn (Perl); disabled by default in the recipes but installed for completeness.
RUN git clone --depth 1 https://github.com/wireghoul/dotdotpwn.git /opt/dotdotpwn \
    && chmod +x /opt/dotdotpwn/dotdotpwn.pl \
    && printf '#!/bin/sh\nexec perl /opt/dotdotpwn/dotdotpwn.pl "$@"\n' > /usr/local/bin/dotdotpwn \
    && chmod +x /usr/local/bin/dotdotpwn || echo "WARN: dotdotpwn skipped"

# ---- Optional heavy extras ----
RUN if [ "$WITH_HEAVY" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends default-jre-headless \
      && curl -fsSL -o /tmp/ghidra.zip https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.2.1_build/ghidra_11.2.1_PUBLIC_20241105.zip \
      && unzip -q /tmp/ghidra.zip -d /opt && mv /opt/ghidra_11.2.1_PUBLIC /opt/ghidra \
      && ln -sf /opt/ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless \
      && rm -f /tmp/ghidra.zip && apt-get clean && rm -rf /var/lib/apt/lists/* \
      || echo "WARN: ghidra skipped"; \
    fi
# metasploit/msfvenom from the RubyGem: apt.metasploit.com is 403 on some networks.
RUN if [ "$WITH_HEAVY" = "true" ]; then \
      gem install --no-document -n /usr/local/bin metasploit-framework \
      && msfvenom --version \
      || echo "WARN: msfvenom skipped"; \
    fi

# ---- Downloaded binaries ----
COPY --from=gobuild /out/ /usr/local/bin/
COPY --from=fetch /dl/feroxbuster /dl/rustscan /dl/x8 /dl/pwninit /dl/linpeas.sh /dl/trivy-bin /dl/terrascan /usr/local/bin/
RUN for b in feroxbuster rustscan x8 pwninit linpeas.sh terrascan; do \
      if [ -s "/usr/local/bin/$b" ]; then chmod +x "/usr/local/bin/$b"; else rm -f "/usr/local/bin/$b"; fi; \
    done \
    && if [ -s /usr/local/bin/trivy-bin ]; then \
         chmod +x /usr/local/bin/trivy-bin && mv /usr/local/bin/trivy-bin /usr/local/bin/trivy; \
       else rm -f /usr/local/bin/trivy-bin; fi

# Bake official nuclei templates at build time (rebuild to refresh).
# NUCLEI_CONFIG_DIR keeps nuclei's config off $HOME, because the sandbox mounts
# /tmp (HOME) as an empty tmpfs.
ENV NUCLEI_CONFIG_DIR=/opt/nuclei-config
RUN nuclei -update-templates -update-template-dir /opt/nuclei-templates >/dev/null 2>&1 \
    && chmod -R a+rX /opt/nuclei-templates /opt/nuclei-config

ENV HOME=/tmp
ENV PATH=/usr/local/sbin:/usr/local/bin:/opt/tools/bin:/opt/tools/venv/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Default wordlist expected by the ffuf/gobuster recipes. Keep it small and deterministic:
# large wordlists can be supplied per call when a deeper enumeration is justified.
RUN mkdir -p /usr/share/wordlists/dirb && printf '%s\n' \
      admin login logout register signup signin api api/v1 api/v2 v1 v2 \
      health healthz status ping version info metrics debug \
      .git/HEAD .git/config .env .env.local .htaccess robots.txt sitemap.xml \
      crossdomain.xml security.txt well-known openapi.json swagger.json swagger-ui \
      graphql graphiql backup backups bak old tmp temp test tests dev staging uat \
      upload uploads files file download downloads assets static media images img css js \
      server-status phpinfo phpmyadmin adminer console dashboard panel manage manager \
      config config.json config.php wp-admin wp-login.php wp-content xmlrpc.php \
      cgi-bin cpanel webmail mail ftp ssh .svn .hg .DS_Store \
      index index.html index.php home default main \
      user users account accounts profile settings password reset \
      search results report reports logs log private public internal \
      > /usr/share/wordlists/dirb/common.txt \
    && chmod 0644 /usr/share/wordlists/dirb/common.txt

# http-framework-test imports httpx from the tools venv. Verify the bare `python3`
# on PATH resolves to the venv and can import every module the recipes need.
RUN /opt/tools/venv/bin/pip install --no-cache-dir 'httpx[http2]' charset-normalizer \
    && python3 -c "import sys, httpx, h2, requests, bs4, lxml, yaml, chardet; assert sys.prefix == '/opt/tools/venv', sys.prefix" \
    && for c in arjun bloodhound-python ropper ROPgadget scout checkov prowler netexec paramspider graphqlmap kube-hunter volatility3 enum4linux-ng; do \
         command -v "$c" >/dev/null 2>&1 || echo "WARN: $c not installed"; \
       done \
    && printf '#!/bin/sh\nexec /opt/tools/venv/bin/python3 "$@"\n' > /opt/tools/bin/python3 \
    && chmod +x /opt/tools/bin/python3 \
    && cp /opt/tools/bin/python3 /opt/tools/bin/python

# Files created by root are world-readable already; a recursive chmod here would
# copy the whole tool tree into one more layer.
RUN useradd --uid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin tools

WORKDIR /work
USER 10001:10001

ENTRYPOINT ["/usr/bin/env"]
