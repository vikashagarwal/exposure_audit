# frozen_string_literal: true

require "date"

module ExposureAudit
  # The Ruby, Node.js and Python versions the project pins, checked against NVD (CVEs whose affected version
  # ranges include the exact version) and endoflife.date (end of security support, latest patch), and the end
  # of life of the Rails and Django versions it locks.
  module Runtimes
    NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    EOL_URL = "https://endoflife.date/api/%s.json"
    PRODUCTS = {
      "ruby" => { label: "Ruby", cpe: "cpe:2.3:a:ruby-lang:ruby", eol: "ruby", line: ->(v) { v.split(".")[0, 2].join(".") } },
      "node" => { label: "Node.js", cpe: "cpe:2.3:a:nodejs:node.js", eol: "nodejs", line: ->(v) { Runtimes.node_line(v) } },
      "python" => { label: "Python", cpe: "cpe:2.3:a:python:python", eol: "python", line: ->(v) { v.split(".")[0, 2].join(".") } }
    }.freeze

    # Frameworks read from the lockfiles, for their end of life; their CVEs are found as packages.
    #   packages  the first of these in a lockfile gives the version
    FRAMEWORKS = {
      "rails" => { label: "Rails", eol: "rails", ecosystem: "RubyGems", packages: %w[rails railties actionpack] },
      "django" => { label: "Django", eol: "django", ecosystem: "PyPI", packages: %w[django] }
    }.freeze
    # A support end this close is pointed out.
    ENDS_SOON_DAYS = 90

    # Servers and base OS images the project runs in containers, as its Dockerfiles and compose files name them.
    #   images  image names that ship it (after docker.io/ and library/ are dropped)
    #   eol     endoflife.date product
    #   cpe     NVD product(s) for CVEs of an exact version; nil = end of life only (an OS image's CVEs are in its
    #           packages, which need an image scanner such as `trivy image`)
    SERVICES = {
      "postgresql" => { label: "PostgreSQL", images: %w[postgres postgis/postgis bitnami/postgresql timescale/timescaledb],
                        eol: "postgresql", cpe: ["cpe:2.3:a:postgresql:postgresql"] },
      "mysql" => { label: "MySQL", images: %w[mysql mysql/mysql-server bitnami/mysql], eol: "mysql",
                   cpe: ["cpe:2.3:a:oracle:mysql", "cpe:2.3:a:oracle:mysql_server"] },
      "mariadb" => { label: "MariaDB", images: %w[mariadb bitnami/mariadb], eol: "mariadb", cpe: ["cpe:2.3:a:mariadb:mariadb"] },
      "redis" => { label: "Redis", images: %w[redis bitnami/redis], eol: "redis", cpe: ["cpe:2.3:a:redis:redis"] },
      "elasticsearch" => { label: "Elasticsearch", images: %w[elasticsearch docker.elastic.co/elasticsearch/elasticsearch bitnami/elasticsearch],
                           eol: "elasticsearch", cpe: ["cpe:2.3:a:elastic:elasticsearch"] },
      "mongodb" => { label: "MongoDB", images: %w[mongo bitnami/mongodb], eol: "mongodb", cpe: ["cpe:2.3:a:mongodb:mongodb"] },
      "memcached" => { label: "Memcached", images: %w[memcached bitnami/memcached], eol: "memcached", cpe: ["cpe:2.3:a:memcached:memcached"] },
      "rabbitmq" => { label: "RabbitMQ", images: %w[rabbitmq bitnami/rabbitmq], eol: "rabbitmq",
                      cpe: ["cpe:2.3:a:broadcom:rabbitmq_server"] },
      "nginx" => { label: "nginx", images: %w[nginx nginxinc/nginx-unprivileged bitnami/nginx], eol: "nginx",
                   cpe: ["cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"] },
      "debian" => { label: "Debian", images: %w[debian], eol: "debian", cpe: nil, os: true },
      "ubuntu" => { label: "Ubuntu", images: %w[ubuntu], eol: "ubuntu", cpe: nil, os: true },
      "alpine" => { label: "Alpine Linux", images: %w[alpine], eol: "alpine-linux", cpe: nil, os: true }
    }.freeze
    SERVICE_IMAGES = SERVICES.flat_map { |key, s| s[:images].map { |i| [i, key] } }.to_h.freeze
    # Codenames in image tags: "debian:bookworm-slim", "ruby:3.3-slim-bullseye", "ubuntu:jammy".
    DEBIAN_CODENAMES = { "jessie" => "8", "stretch" => "9", "buster" => "10", "bullseye" => "11", "bookworm" => "12",
                         "trixie" => "13", "forky" => "14" }.freeze
    UBUNTU_CODENAMES = { "trusty" => "14.04", "xenial" => "16.04", "bionic" => "18.04", "focal" => "20.04", "jammy" => "22.04",
                         "noble" => "24.04", "oracular" => "24.10", "plucky" => "25.04", "questing" => "25.10",
                         "resolute" => "26.04" }.freeze

    # LTS codenames, as .nvmrc ("lts/hydrogen") and Docker tags ("node:gallium-alpine") name them.
    NODE_CODENAMES = { "argon" => "4", "boron" => "6", "carbon" => "8", "dubnium" => "10", "erbium" => "12", "fermium" => "14",
                       "gallium" => "16", "hydrogen" => "18", "iron" => "20", "jod" => "22", "krypton" => "24" }.freeze
    # Lines endoflife.date does not list: Node.js before 4 (0.x; 1 to 3 were io.js).
    OLD_LINES = { "node" => { "0.12" => "2016-12-31", "0.10" => "2016-10-31", "0.8" => "2014-07-31" } }.freeze

    Pin = Compat.kw_struct(:runtime, :version, :where) do
      def exact?
        version =~ /\A\d+\.\d+\.\d+\z/ ? true : false
      end
    end

    module_function

    # A runtime's, service's or framework's entry.
    def product(key)
      PRODUCTS[key] || SERVICES[key] || FRAMEWORKS[key]
    end

    # One pin per framework version in the lockfiles, e.g. Pin(runtime: "rails", version: "8.0.4", where: ["Gemfile.lock"]).
    def detect_frameworks(packages)
      FRAMEWORKS.flat_map do |key, fw|
        mine = packages.select { |p| p.ecosystem == fw[:ecosystem] && fw[:packages].include?(p.name.to_s.downcase) && p.version.to_s =~ /\A\d+\.\d/ }
        firsts = mine.group_by(&:lockfile).values.map { |list| list.min_by { |p| fw[:packages].index(p.name.downcase) } }
        firsts.group_by(&:version).map { |v, list| Pin.new(runtime: key, version: v, where: list.map(&:lockfile).uniq) }
      end
    end

    # "3.12.4" from what a project writes for Python ("3.12.4", "python-3.12.4", "3.12-slim"); nil for "3" and PyPy.
    def python_version(raw)
      raw.to_s.strip[/\A(?:python-)?(\d+\.\d+(?:\.\d+)?)/, 1]
    end

    # "0.12.18" -> "0.12", "18.19.0" -> "18".
    def node_line(version)
      parts = version.to_s.split(".")
      parts.first == "0" ? parts[0, 2].join(".") : parts.first.to_s
    end

    # A Node.js version as a project writes it -> "18.19.0", "18" or nil when it names no version:
    # "v18.19.0", "lts/hydrogen", "hydrogen-alpine", "18.x", "^16.13.0", "~14.17". Not: "lts/*", "node", "current",
    # ">=14" (a minimum, not what runs), io.js.
    def node_version(raw)
      v = raw.to_s.strip.downcase
      return nil if v.empty? || v.start_with?("iojs")

      v = v.sub(%r{\Alts[/-]}, "")
      name = v[/\A([a-z]+)(?:[-.]|\z)/, 1]
      return NODE_CODENAMES[name] if name && NODE_CODENAMES[name]

      range = v =~ /\A[\^~]/ # "^16.13.0" allows any 16.x from 16.13.0 on: only the line is known
      v = v.sub(/\A[\^~=]\s*/, "").sub(/\Av/, "")
      if range then v[/\A(\d+)(?:\.[\dx*]+){0,2}\z/, 1]
      elsif v =~ /\A(\d+)(?:\.(?:x|\*))+\z/ then Regexp.last_match(1)
      elsif v =~ /\A(\d+(?:\.\d+){0,2})(?:[-+][\w.-]*)?\z/ then Regexp.last_match(1)
      end
    end

    # Every pin found, e.g. [Pin(runtime: "ruby", version: "3.2.3", where: [".ruby-version"])]
    def detect(source, manifests)
      pins = []
      # "ruby-1.9.3-p551" / "2.0.0p648" -> "1.9.3" / "2.0.0"; JRuby, TruffleRuby and Rubinius pins are not MRI and are left out.
      add = lambda do |rt, v, where|
        ver = v.to_s.strip.sub(/\A(ruby-|v)/, "").sub(/-?p\d+\z/, "")
        pins << Pin.new(runtime: rt, version: ver, where: where) if ver =~ /\A\d/
      end
      source.files.each do |f|
        base = File.basename(f)
        case base
        when ".ruby-version" then add.call("ruby", source.read(f).to_s.lines.first, f)
        when ".rvmrc" # Rails 2/3-era projects: `rvm use 1.9.3-p551@app --create`
          add.call("ruby", source.read(f).to_s[/(?:\brvm\b.*?\s|environment_id=["']?)(?:ruby-)?(\d+\.\d+\.\d+(?:-?p\d+)?)/, 1], f)
        when ".nvmrc", ".node-version" then add.call("node", node_version(source.read(f).to_s.lines.first), f)
        when ".tool-versions" # asdf names it nodejs, mise node
          text = source.read(f).to_s
          add.call("ruby", text[/^ruby\s+(\S+)/, 1], f)
          add.call("node", node_version(text[/^node(?:js)?\s+(\S+)/, 1]), f)
          add.call("python", python_version(text[/^python\s+(\S+)/, 1]), f)
        when ".python-version" then add.call("python", python_version(source.read(f).to_s.lines.first), f)
        when "runtime.txt" # Heroku: python-3.12.4
          line = source.read(f).to_s.lines.first.to_s
          add.call("python", python_version(line), f) if line.start_with?("python-")
        when "Pipfile"
          add.call("python", python_version(source.read(f).to_s[/^\s*python_(?:full_)?version\s*=\s*["']([\d.]+)["']/, 1]), f)
        when "Gemfile"
          add.call("ruby", source.read(f).to_s[/^\s*ruby\s+["']([\d.]+)["']/, 1], f)
        when "package.json"
          data = begin
            JSON.parse(source.read(f).to_s)
          rescue StandardError
            {}
          end
          data = {} unless data.is_a?(Hash)
          # Volta pins the exact version; engines often gives a line ("18.x", "^18.12.0") or only a minimum (skipped).
          add.call("node", node_version(data.dig("volta", "node")), f) if data["volta"].is_a?(Hash)
          add.call("node", node_version(data["engines"]["node"]), f) if data["engines"].is_a?(Hash)
        when /\ADockerfile/, /\.dockerfile\z/i
          text = source.read(f).to_s
          text.scan(/^FROM\s+(?:--\S+\s+)?(?:docker\.io\/)?(?:library\/)?ruby:(\d+(?:\.\d+){0,2})/i).each { |(v)| add.call("ruby", v, f) }
          text.scan(/^FROM\s+(?:--\S+\s+)?(?:docker\.io\/)?(?:library\/)?node:([\w.-]+)/i).each { |(v)| add.call("node", node_tag(v), f) }
          text.scan(/^FROM\s+(?:--\S+\s+)?(?:docker\.io\/)?(?:library\/)?python:([\w.-]+)/i).each { |(v)| add.call("python", python_version(v), f) }
          text.scan(/^(?:ENV|ARG)\s+PYTHON_VERSION[= ]v?(\d+\.\d+(?:\.\d+)?)/).each { |(v)| add.call("python", v, f) }
          text.scan(/setup_(\d+)\.x/).each { |(v)| add.call("node", v, f) }
          text.scan(/^(?:ENV|ARG)\s+NODE_VERSION[= ]v?(\d+(?:\.\d+){0,2})/).each { |(v)| add.call("node", v, f) }
          # Rails 7.1+ generated Dockerfile: ARG RUBY_VERSION=3.3.0 / FROM ruby:$RUBY_VERSION-slim
          text.scan(/^ARG\s+RUBY_VERSION=v?(\d+(?:\.\d+){0,2})/).each { |(v)| add.call("ruby", v, f) }
        when /\A(docker-)?compose.*\.ya?ml\z/
          source.read(f).to_s.scan(/image:\s*["']?(?:docker\.io\/)?(?:library\/)?(ruby|node|python):([\w.-]+)/).each do |rt, v|
            add.call(rt, { "node" => node_tag(v), "python" => python_version(v) }.fetch(rt) { v[/\A\d+(?:\.\d+){0,2}/] }, f)
          end
        end
      end
      manifests.each { |m| add.call("ruby", m.ruby_version, m.path) if m.respond_to?(:ruby_version) && m.ruby_version }
      pins.group_by { |p| [p.runtime, p.version] }.map do |(rt, v), list|
        Pin.new(runtime: rt, version: v, where: list.map(&:where).uniq)
      end
    end

    # Every server and base OS image pinned in Dockerfiles and compose files, e.g.
    # [Pin(runtime: "postgresql", version: "16", where: ["docker-compose.yml"])]. "latest" and untagged images are skipped.
    def detect_services(source)
      pins = []
      source.files.each do |f|
        base = File.basename(f)
        refs =
          if base =~ /\ADockerfile/ || base =~ /\.dockerfile\z/i
            source.read(f).to_s.scan(/^\s*FROM\s+(?:--\S+\s+)*(\S+)/i).flatten
          elsif base =~ /\A(docker-)?compose.*\.ya?ml\z/
            source.read(f).to_s.scan(/^\s*image:\s*["']?([^\s"'#]+)/).flatten
          else
            []
          end
        refs.each { |ref| image_pins(ref).each { |key, v| pins << Pin.new(runtime: key, version: v, where: f) } }
      end
      pins.group_by { |p| [p.runtime, p.version] }.map do |(rt, v), list|
        Pin.new(runtime: rt, version: v, where: list.map(&:where).uniq)
      end
    end

    # "postgres:16.4-alpine3.20" -> [["postgresql", "16.4"], ["alpine", "3.20"]]; "ruby:3.3-slim-bookworm" -> [["debian", "12"]].
    def image_pins(ref)
      name, tag = image_parts(ref)
      return [] unless name && tag && tag != "latest"

      out = []
      key = SERVICE_IMAGES[name]
      if key
        v = service_version(key, tag)
        out << [key, v] if v
      end
      words = tag.downcase.split(/[-_]/)
      unless key == "debian" || (code = words.find { |w| DEBIAN_CODENAMES[w] }).nil?
        out << ["debian", DEBIAN_CODENAMES[code]]
      end
      unless key == "ubuntu" || (code = words.find { |w| UBUNTU_CODENAMES[w] }).nil?
        out << ["ubuntu", UBUNTU_CODENAMES[code]]
      end
      out << ["alpine", Regexp.last_match(1)] if key != "alpine" && tag =~ /alpine(\d+\.\d+(?:\.\d+)?)/
      out
    end

    # An image reference -> [name, tag]: drops the digest, Docker Hub's host and library/, and fills
    # compose's ${VAR:-default}. nil when the tag still holds a variable.
    def image_parts(ref)
      r = ref.to_s.strip.sub(/@sha256:\h+\z/, "").gsub(/\$\{\w+:?-([^}]*)\}/, '\1')
      return nil if r.empty? || r.include?("$")

      tag = r[%r{:([^/:]+)\z}, 1]
      name = tag ? r[0...-(tag.size + 1)] : r
      name = name.downcase.sub(%r{\A(?:docker\.io|index\.docker\.io|registry-1\.docker\.io)/}, "").sub(%r{\Alibrary/}, "")
      [name, tag]
    end

    def service_version(key, tag)
      t = tag.downcase
      case key
      when "debian"
        DEBIAN_CODENAMES[t.split("-").first] || t[/\A(\d+(?:\.\d+)?)/, 1]
      when "ubuntu"
        UBUNTU_CODENAMES[t.split("-").first] || t[/\A(\d+\.\d+(?:\.\d+)?)/, 1]
      when "alpine"
        t[/\A(\d+\.\d+(?:\.\d+)?)/, 1]
      else
        t[/\A(\d+(?:\.\d+){0,2})/, 1]
      end
    end

    # A node image tag -> version: "18.19.0-bookworm-slim" -> "18.19.0", "hydrogen-alpine" -> "18", "lts" -> nil.
    def node_tag(tag)
      tag.to_s =~ /\A(\d+(?:\.\d+){0,2})/ ? Regexp.last_match(1) : node_version(tag)
    end

    # Applies config overrides: an exact version for a pinned line ("20" -> "20.20.2").
    def apply_overrides(pins, config)
      pins.map do |p|
        exact = config["runtimes"][p.runtime].to_s.strip
        if !p.exact? && !exact.empty? && (exact == p.version || exact.start_with?("#{p.version}."))
          Pin.new(runtime: p.runtime, version: exact, where: p.where + ["(exact version from config)"])
        else
          p
        end
      end.uniq { |p| [p.runtime, p.version] }
    end

    def eol_info(pin)
      return service_eol(pin) if SERVICES[pin.runtime] || FRAMEWORKS[pin.runtime]

      prod = PRODUCTS[pin.runtime]
      line = pin.runtime == "ruby" ? pin.version.split(".")[0, 2].join(".") : prod[:line].call(pin.version)
      old = OLD_LINES.fetch(pin.runtime, {})
      if line.start_with?("0.") && pin.runtime == "node"
        return { line: line, known: true, eol: old[line] || "yes", ended: true, latest: nil, behind: false }
      end

      cycles = Http.get_json(format(EOL_URL, prod[:eol]), cache_ttl: 86_400) || []
      c = cycles.find { |x| x["cycle"].to_s == line }
      return { line: line, known: false } unless c

      eol = c["eol"]
      eol_date = eol.is_a?(String) ? (Date.parse(eol) rescue nil) : nil
      ended = eol == true || (eol_date && eol_date <= Date.today)
      { line: line, known: true, eol: eol_date&.to_s || (eol == true ? "yes" : "not announced"), ended: ended ? true : false,
        days_left: days_left(eol_date), latest: c["latest"], behind: pin.exact? && c["latest"] && Version.parse(c["latest"]) &&
          Version.parse(pin.version) && Version.parse(c["latest"]) > Version.parse(pin.version) }
    rescue Error
      { line: line, known: false }
    end

    # Days until support ends; nil when it has ended or no date is known.
    def days_left(date)
      date && date > Date.today ? (date - Date.today).to_i : nil
    end

    # A service's (or framework's) support line: the longest endoflife.date cycle the version starts with ("8.0.36" -> "8.0"), or for
    # a pin that names only a major version ("8"), the newest cycle in it, which is what that image tag pulls today.
    def service_eol(pin)
      prod = product(pin.runtime)
      v = pin.version
      full = pin.exact? || (FRAMEWORKS[pin.runtime] && v =~ /\A\d+(\.\d+){2,}/) # Rails security releases: 8.0.4.1
      cycles = Http.get_json(format(EOL_URL, prod[:eol]), cache_ttl: 86_400) || []
      c = cycles.select { |x| v == x["cycle"].to_s || v.start_with?("#{x['cycle']}.") }.max_by { |x| x["cycle"].to_s.size } ||
          cycles.find { |x| x["cycle"].to_s.start_with?("#{v}.") }
      return older_than_listed(v, cycles) || { line: v, known: false } unless c

      eol = c["eol"]
      eol_date = eol.is_a?(String) ? (Date.parse(eol) rescue nil) : nil
      ended = eol == true || (eol_date && eol_date <= Date.today)
      latest = c["latest"]
      { line: c["cycle"].to_s, known: true, eol: eol_date&.to_s || (eol == true ? "yes" : "not announced"), ended: ended ? true : false,
        days_left: days_left(eol_date), latest: latest, behind: full && latest && Version.parse(latest) && Version.parse(v) &&
          Version.parse(latest) > Version.parse(v) ? true : false }
    rescue Error
      { line: pin.version, known: false }
    end

    # endoflife.date drops old minor lines (Elasticsearch lists 8.16 onwards, not 8.5). A version older than the
    # oldest listed line of its major version, when that line has itself ended, ended earlier still.
    def older_than_listed(version, cycles)
      mine = Version.parse(version) or return nil
      major = version.split(".").first
      same = cycles.select { |x| x["cycle"].to_s.split(".").first == major && x["cycle"].to_s.include?(".") }
      # A major version that is not listed at all (Rails 3) is older than the oldest line of the ones that are.
      same = cycles.select { |x| x["cycle"].to_s =~ /\A\d+\.\d+\z/ } if same.empty? && cycles.none? { |x| x["cycle"].to_s == major }
      oldest = same.min_by { |x| Version.parse(x["cycle"].to_s) || Gem::Version.new("0") } or return nil
      return nil unless mine < Version.parse(oldest["cycle"].to_s)

      eol = oldest["eol"]
      eol_date = eol.is_a?(String) ? (Date.parse(eol) rescue nil) : nil
      return nil unless eol == true || (eol_date && eol_date <= Date.today)

      { line: version.split(".")[0, 2].join("."), known: true, ended: true, behind: false, latest: same.first && same.first["latest"],
        eol: "before #{eol_date || "the #{oldest['cycle']} line"}" }
    end

    # True when NVD can be asked for CVEs of this pin: an exact version of a product that has a CPE.
    def cve_checkable?(pin)
      pin.exact? && !Array(product(pin.runtime)[:cpe]).empty?
    end

    # CVEs whose NVD configurations include this exact version.
    def nvd_findings(pin, api_key: ENV["NVD_API_KEY"], log: nil)
      prod = product(pin.runtime)
      found = Array(prod[:cpe]).flat_map { |cpe| nvd_cves(cpe, pin.version, api_key: api_key) }
                               .uniq { |cve| cve["id"] }.map { |cve| build(cve, pin, prod) }
      log&.call("NVD: #{prod[:label]} #{pin.version}: #{found.size} CVEs")
      found
    end

    # The same for a library copied into the project whose advisories exist only in NVD (no OSV package entry),
    # e.g. Prototype, which Rails 1.x-3.0 shipped in public/javascripts.
    # others: filled with "CVE-x (versions)" for CVEs NVD lists for other versions of the library only.
    def nvd_package_findings(pkg, cpe, api_key: ENV["NVD_API_KEY"], log: nil, others: nil)
      found = nvd_cves(cpe, pkg.version, api_key: api_key, others: others).map do |cve|
        f = cve_fields(cve)
        Finding.new(
          id: cve["id"], kind: :package, title: "#{pkg.name} #{pkg.version}: #{f[:desc][0, 120]}", summary: f[:desc][0, 300],
          details: f[:desc][0, 1500], severity: f[:severity], score: f[:score], vector: f[:vector], published: f[:published],
          references: f[:references],
          affects: [{ package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, lockfile: pkg.lockfile, origin: pkg.origin,
                      fixed_in: [], direct: pkg.direct, dev: pkg.dev, note: pkg.note, parents: [] }],
          found_by: ["nvd"]
        )
      end
      log&.call("NVD: #{pkg.name} #{pkg.version}: #{found.size} CVEs")
      found
    end

    def nvd_cves(cpe, version, api_key: ENV["NVD_API_KEY"], others: nil)
      headers = api_key ? { "apiKey" => api_key } : {}
      out = []
      start = 0
      loop do
        url = "#{NVD_URL}?virtualMatchString=#{cpe}:#{version}:*:*:*:*:*:*:*&resultsPerPage=2000&startIndex=#{start}"
        data = Http.get_json(url, headers: headers, cache_ttl: 21_600) or break
        Array(data["vulnerabilities"]).each do |v|
          cve = v["cve"]
          next if cve["vulnStatus"].to_s =~ /reject/i

          if affected?(cve, cpe, version)
            out << cve
          elsif others
            others << "#{cve['id']} (#{listed_versions(cve, cpe).join(', ')})"
          end
        end
        start += data["resultsPerPage"].to_i
        break if start >= data["totalResults"].to_i || data["resultsPerPage"].to_i.zero?

        sleep(api_key ? 1 : 6)
      end
      out
    end

    # True when a configuration node lists this product with a range or exact version covering `version`.
    def affected?(cve, cpe_prefix, version)
      mine = Version.parse(version) or return false
      Array(cve["configurations"]).flat_map { |c| Array(c["nodes"]) }.flat_map { |n| Array(n["cpeMatch"]) }.any? do |m|
        next false unless m["vulnerable"] && m["criteria"].to_s.start_with?("#{cpe_prefix}:")

        crit_version = m["criteria"].split(":")[5]
        if crit_version && crit_version != "*" && crit_version != "-"
          Version.parse(crit_version) == mine
        else
          bounds = %w[versionStartIncluding versionStartExcluding versionEndIncluding versionEndExcluding]
          next false if bounds.none? { |b| m[b] }

          ok = true
          ok &&= mine >= Version.parse(m["versionStartIncluding"]) if m["versionStartIncluding"]
          ok &&= mine > Version.parse(m["versionStartExcluding"]) if m["versionStartExcluding"]
          ok &&= mine <= Version.parse(m["versionEndIncluding"]) if m["versionEndIncluding"]
          ok &&= mine < Version.parse(m["versionEndExcluding"]) if m["versionEndExcluding"]
          ok
        end
      end
    end

    # The versions or ranges a CVE's NVD configurations name for one product, e.g. ["1.7.3", "< 2.0.1"].
    def listed_versions(cve, cpe_prefix)
      Array(cve["configurations"]).flat_map { |c| Array(c["nodes"]) }.flat_map { |n| Array(n["cpeMatch"]) }.map do |m|
        next unless m["vulnerable"] && m["criteria"].to_s.start_with?("#{cpe_prefix}:")

        v = m["criteria"].split(":")[5]
        next v if v && v != "*" && v != "-"

        [m["versionStartIncluding"] && ">= #{m['versionStartIncluding']}", m["versionStartExcluding"] && "> #{m['versionStartExcluding']}",
         m["versionEndIncluding"] && "<= #{m['versionEndIncluding']}", m["versionEndExcluding"] && "< #{m['versionEndExcluding']}"].compact.join(" ")
      end.compact.reject(&:empty?).uniq
    end

    def cve_fields(cve)
      metric = %w[cvssMetricV31 cvssMetricV30 cvssMetricV40 cvssMetricV2].map { |k| Array(cve.dig("metrics", k)).first }.compact.first
      data = metric && metric["cvssData"]
      sev = (data && (data["baseSeverity"] || metric["baseSeverity"])).to_s.upcase
      sev = "MODERATE" if sev == "MEDIUM"
      { desc: Array(cve["descriptions"]).find { |d| d["lang"] == "en" }&.dig("value").to_s,
        severity: sev.empty? ? "UNRATED" : sev, score: data && data["baseScore"], vector: data && data["vectorString"],
        published: cve["published"].to_s[0, 10],
        references: ["https://nvd.nist.gov/vuln/detail/#{cve['id']}"] + Array(cve["references"]).map { |r| r["url"] }.first(5) }
    end

    def build(cve, pin, prod)
      f = cve_fields(cve)
      desc = f[:desc]
      Finding.new(
        id: cve["id"], kind: :runtime, title: "#{prod[:label]} #{pin.version}: #{desc[0, 120]}",
        summary: desc[0, 300], details: desc[0, 1500], severity: f[:severity],
        score: f[:score], vector: f[:vector], published: f[:published],
        references: f[:references],
        affects: [{ package: prod[:label], version: pin.version, ecosystem: "runtime", lockfile: pin.where.join(", "),
                    origin: SERVICES[pin.runtime] ? :service : :runtime, fixed_in: [] }],
        found_by: ["nvd"]
      )
    end
  end
end
