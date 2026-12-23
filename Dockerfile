# exposure_audit without installing Ruby. Also what the GitHub Action (action.yml) runs.
#
#   docker run --rm -v "$PWD:/work" ghcr.io/vikashagarwal/exposure_audit
#
# Brakeman is left out: its license does not allow every use, so it is yours to add (see the README).
FROM ruby:3.4-alpine
LABEL org.opencontainers.image.source="https://github.com/vikashagarwal/exposure_audit" \
      org.opencontainers.image.description="Lists the vulnerabilities a Rails app is really exposed to, and what to fix first" \
      org.opencontainers.image.licenses="MIT"
RUN apk add --no-cache git npm python3 py3-pip \
 && gem install --no-document bundler-audit -v "~> 0.9"
COPY lib /opt/exposure_audit/lib
COPY exe /opt/exposure_audit/exe
COPY docker /opt/exposure_audit/docker
COPY LICENSE.txt /opt/exposure_audit/
WORKDIR /work
ENTRYPOINT ["ruby", "/opt/exposure_audit/docker/run.rb"]
