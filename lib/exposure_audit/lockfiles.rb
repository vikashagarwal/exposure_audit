# frozen_string_literal: true

require "json"
require "yaml"

module ExposureAudit
  # Finds and reads every package source in the project:
  #   Gemfile.lock (with Gemfile groups), gemspecs of vendored gems and engines,
  #   package-lock.json / npm-shrinkwrap.json, yarn.lock (v1 and berry), pnpm-lock.yaml,
  #   bun.lock, requirements*.txt, poetry.lock, Pipfile.lock.
  #   Rails 2.x apps without Bundler: RAILS_GEM_VERSION and config.gem in config/environment.rb, Rails frozen
  #   into vendor/rails, and gems unpacked into vendor/gems.
  # Vendored JavaScript libraries (files copied into the project) are found by VendoredJs.
  module Lockfiles
    module_function

    PATTERNS = {
      gemfile_lock: /(\A|\/)(Gemfile|gems)\.lock\z/,
      gemspec: /\.gemspec\z/,
      npm: /(\A|\/)(package-lock|npm-shrinkwrap)\.json\z/,
      yarn: /(\A|\/)yarn\.lock\z/,
      pnpm: /(\A|\/)pnpm-lock\.yaml\z/,
      bun: /(\A|\/)bun\.lockb?\z/,
      requirements: /(\A|\/)requirements[^\/]*\.txt\z/,
      poetry: /(\A|\/)poetry\.lock\z/,
      pipfile: /(\A|\/)Pipfile\.lock\z/,
      uv: /(\A|\/)uv\.lock\z/,
      github_actions: %r{(\A|/)\.github/workflows/[^/]+\.ya?ml\z|(\A|/)action\.ya?ml\z},
      rails2_environment: %r{(\A|/)config/environment\.rb\z},
      vendored_rails: %r{(\A|/)vendor/rails/(actionpack|activerecord|activesupport|actionmailer|activeresource|railties)/lib/[^/]+/version\.rb\z},
      unpacked_gem: %r{(\A|/)vendor/gems/[^/]+/\.specification\z}
    }.freeze

    # The gems a Rails 2.x version is made of (advisories are filed against these, not only "rails").
    RAILS2_COMPONENTS = %w[rails actionpack activerecord activesupport actionmailer activeresource].freeze
    # Kinds that only sometimes hold packages: left out of the list when they hold none.
    OPTIONAL_KINDS = %i[rails2_environment vendored_rails unpacked_gem].freeze

    def discover(source)
      source.files.each_with_object([]) do |path, out|
        kind = PATTERNS.find { |_, re| path =~ re }&.first or next
        out << [kind, path]
      end
    end

    def read_all(source)
      manifests = discover(source).map do |kind, path|
        text = source.read(path)
        begin
          raise Error, "could not read" unless text
          send("parse_#{kind}", text, path, source)
        rescue StandardError => e
          Manifest.new(path: path, kind: kind, packages: [], unpinned: [], error: "#{e.class}: #{e.message}"[0, 300])
        end
      end
      # A gemspec next to a Gemfile.lock is the project's own gem: its dependencies are in the lock already.
      locked_dirs = manifests.select { |m| m.kind == :gemfile_lock }.map { |m| File.dirname(m.path) }
      manifests.reject do |m|
        (m.kind == :gemspec && (m.packages.empty? || locked_dirs.include?(File.dirname(m.path)))) ||
          (OPTIONAL_KINDS.include?(m.kind) && m.packages.empty? && Array(m.unpinned).empty? && m.error.nil?)
      end
    end

    # ---------------------------------------------------------------- Ruby

    def parse_gemfile_lock(text, path, source)
      specs = {} # name => [version, deps]
      constraints = Hash.new { |h, k| h[k] = [] } # name => [[parent (nil: the Gemfile), its version, "~> 2.0"], ...]
      direct = {}
      checksums = {} # name (ruby platform only) => "sha256=<hex>", from Bundler 2.5+'s CHECKSUMS section
      section = nil
      current = nil
      hosts = [] # of the section being read
      text.each_line do |line|
        line = line.chomp
        if line =~ /\A[A-Z][A-Z ]+\z/
          section = line.strip
          hosts = []
          next
        end
        case section
        when "GEM", "GIT", "PATH", "PLUGIN SOURCE"
          if line =~ /\A {4}([^ (]+) \(([^)]+)\)\z/
            name = Regexp.last_match(1)
            version = Regexp.last_match(2).sub(/-(x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux|musl|ruby).*\z/, "")
            current = name
            specs[name] ||= [version, [], section, hosts]
          elsif line =~ %r{\A {2}remote: https?://([^/\s]+)}
            hosts << GemNames.host_name(Regexp.last_match(1))
          elsif line =~ /\A {6}([^ (]+)(?: \(([^)]+)\))?/ && current
            specs[current][1] << Regexp.last_match(1)
            constraints[Regexp.last_match(1)] << [current, specs[current][0], Regexp.last_match(2)] if Regexp.last_match(2)
          end
        when "DEPENDENCIES"
          if line =~ /\A {2}([^ (!]+)(?: \(([^)]+)\))?/
            direct[Regexp.last_match(1)] = true
            constraints[Regexp.last_match(1)] << [nil, nil, Regexp.last_match(2)] if Regexp.last_match(2)
          end
        when "CHECKSUMS"
          # Platform builds (nokogiri (1.16.0-arm64-darwin)) have their own checksums: keep the plain one only.
          if line =~ /\A {2}([^ (]+) \(([^)]+)\) (sha256=[0-9a-f]{64})/
            checksums[Regexp.last_match(1)] = [Regexp.last_match(2), Regexp.last_match(3)]
          end
        end
      end
      groups = gemfile_groups(source.read(File.join(File.dirname(path), "Gemfile").sub(%r{\A\./}, "")))
      parents = Hash.new { |h, k| h[k] = [] }
      specs.each { |name, (_, deps, _)| deps.each { |d| parents[d] << name } }
      dev_only = dev_only_set(specs, direct, groups)
      packages = specs.map do |name, (version, _, sec, from)|
        Package.new(name: name, version: version, ecosystem: "RubyGems", lockfile: path, direct: direct.key?(name),
                    dev: dev_only.include?(name), parents: parents[name], origin: :lockfile,
                    note: (sec == "GEM" ? nil : "#{sec.downcase} source"), hosts: from,
                    integrity: (checksums[name] && checksums[name][0] == version ? checksums[name][1] : nil))
      end
      ruby = text[/^RUBY VERSION\s*\n\s*ruby ([\d.]+)/, 1]
      jruby = text =~ /^RUBY VERSION\s*\n\s*ruby .*jruby/i ? ["jruby"] : []
      platforms = text[/^PLATFORMS\s*\n((?: +\S.*\n?)+)/, 1].to_s.split("\n").map(&:strip) + jruby
      Manifest.new(path: path, kind: :gemfile_lock, packages: packages, unpinned: [], error: nil).tap do |m|
        m.define_singleton_method(:ruby_version) { ruby }
        m.define_singleton_method(:platforms) { platforms }
        m.define_singleton_method(:gem_groups) { groups }
        m.define_singleton_method(:gem_constraints) { constraints }
      end
    end

    # { gem_name => { groups: [...], require: false|nil } } from a Gemfile's text.
    def gemfile_groups(text)
      out = {}
      return out unless text

      stack = []
      text.each_line do |raw|
        line = raw.sub(/#.*/, "").strip
        next if line.empty?

        if line =~ /\Agroup\s*\(?\s*(.+?)\)?\s*do\b/
          stack << Regexp.last_match(1).scan(/:(\w+)|["'](\w+)["']/).flatten.compact.map(&:to_sym)
        elsif line =~ /\b(do)\s*(\|[^|]*\|)?\s*\z/ && line !~ /\Agem\b/
          stack << nil
        elsif line =~ /\Aend\b/
          stack.pop
        elsif line =~ /\Agem\s*\(?\s*["']([^"']+)["'](.*)/
          name = Regexp.last_match(1)
          rest = Regexp.last_match(2)
          inline = rest.scan(/(?::groups?\s*=>|groups?:)\s*\[?([^\]]+?)\]?(?:,\s*:?\w+(?::|\s*=>)|\z)/).flatten.join(",")
                       .scan(/:(\w+)|["'](\w+)["']/).flatten.compact.map(&:to_sym)
          groups = (stack.compact.flatten + inline).uniq
          out[name] = { groups: groups.empty? ? [:default] : groups, require_false: rest =~ /(?::require\s*=>|require:)\s*false/ ? true : false }
        end
      end
      out
    end

    # Groups whose gems do not run in production: development, test, and Rails 3.1/3.2's assets group
    # (only loaded to build assets: `Bundler.require(*Rails.groups(:assets => %w(development test)))`).
    NON_RUNTIME_GROUPS = %i[development test assets].freeze

    # Gems reachable only from development/test/assets gems.
    def dev_only_set(specs, direct, groups)
      dev_group = lambda do |name|
        g = groups.dig(name, :groups)
        g && !g.empty? && (g - NON_RUNTIME_GROUPS).empty?
      end
      runtime_roots = direct.keys.reject { |n| dev_group.call(n) }
      reach = lambda do |roots|
        seen = {}
        queue = roots.dup
        until queue.empty?
          n = queue.shift
          next if seen[n]

          seen[n] = true
          queue.concat(specs.dig(n, 1) || [])
        end
        seen
      end
      runtime = reach.call(runtime_roots)
      specs.keys.reject { |n| runtime[n] }.select { |n| groups.any? || !direct.empty? }
    end

    # A vendored gem / engine without its own lockfile: its gemspec's runtime dependencies are not
    # pinned, so they are listed as unpinned; the gem itself is not a published package.
    # A quoted string, or %q<...> / %q{...} as older generated gemspecs write them.
    QSTR = '(?:["\']([^"\']+)["\']|%q[<{(\[]([^>})\]]+)[>})\]])'

    def parse_gemspec(text, path, _source)
      deps = text.scan(/add_(?:runtime_)?dependency\s*\(?\s*#{QSTR}(?:\s*,\s*\[?\s*#{QSTR})?/o)
                 .map { |a, b, c, d| [a || b, c || d] }
      exact = deps.select { |_, req| req.to_s =~ /\A=?\s*\d+(\.\d+)+\z/ }
      packages = exact.map do |name, req|
        Package.new(name: name, version: req.sub(/\A=\s*/, ""), ecosystem: "RubyGems", lockfile: path, direct: true,
                    dev: false, parents: [], origin: :vendored_gem)
      end
      unpinned = (deps - exact).map { |name, req| [name, req].compact.join(" ") }
      # A gem copied under vendor/ is a published gem in its own right: check it too.
      own_name = text.match(/\.name\s*=\s*#{QSTR}/o)&.captures&.compact&.first
      own_version = text.match(/\.version\s*=\s*#{QSTR}/o)&.captures&.compact&.first
      own_version = nil unless own_version.to_s =~ /\A\d/
      if path =~ %r{(\A|/)vendor/} && own_name && own_version
        packages << Package.new(name: own_name, version: own_version, ecosystem: "RubyGems", lockfile: path, direct: true,
                                dev: false, parents: [], origin: :vendored_gem, note: "copied into #{File.dirname(path)}")
      end
      Manifest.new(path: path, kind: :gemspec, packages: packages, unpinned: unpinned, error: nil)
    end

    # ---------------------------------------------------------------- Rails 2.x without Bundler

    # config/environment.rb of a Rails 2.x app: RAILS_GEM_VERSION gives the Rails version, config.gem the
    # other gems. Skipped when the app has a Gemfile.lock (Rails 3+, or Rails 2.3 on Bundler).
    def parse_rails2_environment(text, path, source)
      app = File.dirname(File.dirname(path))
      lock = app == "." ? "Gemfile.lock" : File.join(app, "Gemfile.lock")
      empty = Manifest.new(path: path, kind: :rails2_environment, packages: [], unpinned: [], error: nil)
      return empty if source && source.files.include?(lock)

      packages = []
      unpinned = []
      frozen = app == "." ? "vendor/rails/" : File.join(app, "vendor/rails/")
      version = text[/^\s*RAILS_GEM_VERSION\s*=\s*["'](\d+(?:\.\d+)+)["']/, 1]
      if version && !(source && source.files.any? { |f| f.start_with?(frozen) })
        RAILS2_COMPONENTS.each do |name|
          packages << Package.new(name: name, version: version, ecosystem: "RubyGems", lockfile: path, direct: name == "rails",
                                  dev: false, parents: name == "rails" ? [] : ["rails"], origin: :rails2_config,
                                  note: "RAILS_GEM_VERSION in #{path}")
        end
      end
      text.scan(/^\s*config\.gem\s*\(?\s*["']([^"']+)["']([^\n]*)/).each do |name, rest|
        req = rest[/(?::version\s*=>|version:)\s*["']([^"']+)["']/, 1]
        lib_false = rest =~ /(?::lib\s*=>|lib:)\s*false/
        if req.to_s =~ /\A(?:=\s*)?(\d+(?:\.\d+)+)\z/
          packages << Package.new(name: name, version: Regexp.last_match(1), ecosystem: "RubyGems", lockfile: path, direct: true,
                                  dev: false, parents: [], origin: :rails2_config,
                                  note: "config.gem in #{path}#{lib_false ? ' with :lib => false' : ''}")
        else
          unpinned << [name, req].compact.join(" ")
        end
      end
      Manifest.new(path: path, kind: :rails2_environment, packages: packages, unpinned: unpinned, error: nil)
    end

    # vendor/rails/<component>/lib/<component>/version.rb of a Rails app frozen with `rake rails:freeze:gems`.
    def parse_vendored_rails(text, path, _source)
      component = path[%r{vendor/rails/([^/]+)/lib/}, 1]
      parts = %w[MAJOR MINOR TINY].map { |k| text[/^\s*#{k}\s*=\s*(\d+)/, 1] }
      packages = []
      if parts.all?
        packages << Package.new(name: component == "railties" ? "rails" : component, version: parts.join("."),
                                ecosystem: "RubyGems", lockfile: path, direct: true, dev: false, parents: [],
                                origin: :vendored_gem, note: "Rails frozen into #{path[%r{\A(.*?vendor/rails)/}, 1]}")
      end
      Manifest.new(path: path, kind: :vendored_rails, packages: packages, unpinned: [], error: nil)
    end

    # vendor/gems/<name>-<version>/.specification of a gem unpacked with `rake gems:unpack` (Rails 2.x).
    def parse_unpacked_gem(text, path, _source)
      folder = File.basename(File.dirname(path))
      name, version = folder.match(/\A(.+)-(\d[\w.]*)\z/)&.captures
      name ||= text[/^name:\s*(\S+)/, 1]
      version ||= text[/^version:.*\n\s+version:\s*["']?([\d.]+)/, 1]
      packages = []
      if name && version
        packages << Package.new(name: name, version: version, ecosystem: "RubyGems", lockfile: path, direct: true, dev: false,
                                parents: [], origin: :vendored_gem, note: "unpacked into #{File.dirname(path)}")
      end
      Manifest.new(path: path, kind: :unpacked_gem, packages: packages, unpinned: [], error: nil)
    end

    # ---------------------------------------------------------------- JavaScript

    def parse_npm(text, path, _source)
      data = JSON.parse(text)
      root = data.dig("packages", "") || {}
      direct_prod = (root["dependencies"] || data["dependencies_root"] || {}).keys
      direct_dev = (root["devDependencies"] || {}).keys
      constraints = {} # name => [[parent, its version, "^1.2.0"], ...] (npm 7 and newer lockfiles)
      packages = []
      if data["packages"]
        data["packages"].each do |key, info|
          next if key.empty? || info["link"] || !key.include?("node_modules/")
          next unless info["version"]

          name = info["name"] || key.split("node_modules/").last
          top = key.count("/") == 1 || (key.start_with?("node_modules/@") && key.count("/") == 2)
          packages << Package.new(name: name, version: info["version"], ecosystem: "npm", lockfile: path,
                                  direct: top && (direct_prod.include?(name) || direct_dev.include?(name)),
                                  dev: info["dev"] ? true : (info["devOptional"] ? nil : false),
                                  parents: [], origin: :lockfile, integrity: info["integrity"], hosts: hosts_in(info["resolved"]))
        end
        deps = {}
        data["packages"].each do |key, info|
          name = key.empty? ? nil : (info["name"] || key.split("node_modules/").last)
          (info["dependencies"] || {}).each do |d, range|
            next unless name

            (deps[d] ||= []) << name
            (constraints[d] ||= []) << [name, info["version"], range]
          end
        end
        packages.each { |p| p.parents = (deps[p.name] || []).uniq }
      else
        # lockfileVersion 1 (npm 5 and 6): a nested tree. An alias records "npm:real-name@1.2.3"; git, file and
        # link dependencies record a URL or path instead of a version, so there is nothing to look up for them.
        walk = lambda do |tree, parent|
          (tree || {}).each do |key, info|
            next unless info.is_a?(Hash) && info["version"]

            name = key
            version = info["version"].to_s
            if version =~ /\Anpm:(@?[^@]+)@(.+)\z/
              name = Regexp.last_match(1)
              version = Regexp.last_match(2)
            end
            if version =~ /\A\d/
              packages << Package.new(name: name, version: version, ecosystem: "npm",
                                      lockfile: path, direct: parent.nil?, dev: info["dev"] ? true : false,
                                      parents: parent ? [parent] : [], origin: :lockfile, integrity: info["integrity"],
                                      hosts: hosts_in(info["resolved"]))
            end
            walk.call(info["dependencies"], name)
          end
        end
        walk.call(data["dependencies"], nil)
      end
      Manifest.new(path: path, kind: :npm, packages: dedupe(packages), unpinned: [], error: nil).tap do |m|
        m.define_singleton_method(:npm_constraints) { constraints }
      end
    end

    def parse_yarn(text, path, source)
      pkg_json = package_json(source, path)
      packages = []
      written = [] # the name each package has in package.json: its own, or an alias ("old-lodash@npm:lodash@^3.0.0")
      parents = Hash.new { |h, k| h[k] = [] }
      current = nil
      owner = nil
      real = nil
      in_deps = false
      text.each_line do |line|
        if line =~ /\A(?!\s|#)"?(.+?)"?:\s*\z/
          desc = Regexp.last_match(1).split(/",\s*"|,\s*/).first.to_s.delete('"')
          in_deps = false
          next current = owner = nil if desc.start_with?("__metadata")

          current = desc.sub(/\A(@?[^@]+)@.*\z/, '\1')
          real = desc[/\A@?[^@]+@npm:(@?[^@]+)@/, 1]
          owner = real || current
        elsif current && line =~ /\A\s+version:?\s+"?([^"\s]+)"?/
          packages << js_package(current, Regexp.last_match(1), path, pkg_json)
          packages.last.name = owner
          written << current
          current = nil
        elsif owner && !packages.empty? && line =~ /\A  resolved "?([^"\s]+)/
          packages.last.hosts = hosts_in(Regexp.last_match(1))
        elsif owner && !packages.empty? && line =~ /\A  resolution: "?(@?[^@"]+)@([^"]+)/
          # Berry says here what was installed, whatever the names and ranges above are.
          packages.last.name = owner = Regexp.last_match(1)
          packages.last.hosts = hosts_in(Regexp.last_match(2))
        elsif owner && !packages.empty? && line =~ /\A  integrity "?(sha\d+-[A-Za-z0-9+\/=]+)"?\s*\z/
          # yarn v1 only; Berry's `checksum:` hashes its own zip, not the npm tarball, so it is left out.
          packages.last.integrity ||= Regexp.last_match(1)
        elsif owner && line =~ /\A  (optionalD|d)ependencies:?\s*\z/
          in_deps = true
        elsif owner && in_deps && line =~ /\A {4}"?(@?[^"\s:@]+(?:\/[^"\s:@]+)?)"?:?\s/
          parents[Regexp.last_match(1)] << owner
        elsif line =~ /\A  \S/
          in_deps = false
        end
      end
      packages.each_with_index { |p, i| p.parents = parents[written[i]].uniq }
      Manifest.new(path: path, kind: :yarn, packages: dedupe(packages), unpinned: [], error: nil).tap do |m|
        berry = text =~ /^__metadata:/ ? true : false # yarn 2 and newer
        m.define_singleton_method(:berry) { berry }
      end
    end

    def parse_pnpm(text, path, source)
      pkg_json = package_json(source, path)
      # Newer pnpm versions can put two documents in the file: first pnpm itself, a tool that never ships, then the
      # project's packages.
      documents = text.split(/^---[ \t]*$/).map { |t| Compat.yaml_load(t) }.select { |d| d.is_a?(Hash) }
      packages = documents.flat_map do |data|
        tool = documents.size > 1 && (data["importers"] || {}).values.any? { |i| i.is_a?(Hash) && i["packageManagerDependencies"] }
        pnpm_packages(data, path, tool ? {} : pkg_json).each { |p| p.dev = true if tool }
      end
      m = Manifest.new(path: path, kind: :pnpm, packages: dedupe(packages), unpinned: [], error: nil)
      m.define_singleton_method(:workspaces) { documents.any? { |d| (d["importers"] || {}).size > 1 } }
      m
    end

    def pnpm_packages(data, path, pkg_json)
      found = {}
      (data["packages"] || {}).each do |key, info|
        k = key.sub(%r{\A/}, "").sub(/\(.*\z/, "")
        name, version = if k =~ /\A(@?[^@]+)@([^@]+)\z/ then [Regexp.last_match(1), Regexp.last_match(2)]
        elsif k =~ %r{\A(@[^/]+/[^/]+|[^/]+)/([^/]+)\z} then [Regexp.last_match(1), Regexp.last_match(2)]
        end
        next unless name

        pkg = js_package(name, (info.is_a?(Hash) && info["version"]) || version, path, pkg_json)
        pkg.dev = true if info.is_a?(Hash) && info["dev"] == true
        if info.is_a?(Hash) && info["resolution"].is_a?(Hash)
          pkg.integrity = info["resolution"]["integrity"]
          pkg.hosts = hosts_in(info["resolution"]["tarball"] || info["resolution"]["repo"])
        end
        found[k] = pkg
      end
      pnpm_graph(data, found) if data["snapshots"].is_a?(Hash)
      found.values
    end

    # What pulls in what, and what only devDependencies need. pnpm 9 and newer write it under "snapshots", for every
    # project of a workspace; the versions before marked each package with "dev".
    def pnpm_graph(data, found)
      nodes = data["snapshots"]
      # "7.29.7(peer@1.0.0)", or "string-width@4.2.3" for a package installed under another name.
      refs = lambda do |info, kinds|
        kinds.flat_map { |k| info.is_a?(Hash) && info[k].is_a?(Hash) ? info[k].to_a : [] }.map do |name, v|
          v = (v.is_a?(Hash) ? v["version"] : v).to_s
          nodes.key?(v) ? v : "#{name}@#{v}"
        end
      end
      plain = ->(key) { key.sub(/\(.*\z/, "") }
      below = nodes.map { |key, info| [key, refs.call(info, %w[dependencies optionalDependencies])] }.to_h
      reach = lambda do |queue|
        seen = {}
        until queue.empty?
          key = queue.shift
          next if seen[key]

          seen[key] = true
          queue.concat(below[key] || [])
        end
        seen.keys.map { |key| [plain.call(key), true] }.to_h
      end
      projects = (data["importers"] || {}).values
      ships = projects.flat_map { |i| refs.call(i, %w[dependencies optionalDependencies]) }
      dev = projects.flat_map { |i| refs.call(i, %w[devDependencies]) }
      direct = (ships + dev).map { |key| [plain.call(key), true] }.to_h
      ships = reach.call(ships)
      dev = reach.call(dev)
      parents = Hash.new { |h, k| h[k] = [] }
      below.each { |key, list| list.each { |k| parents[plain.call(k)] << found[plain.call(key)].name if found[plain.call(key)] } }
      found.each do |key, pkg|
        pkg.direct = direct.key?(key)
        pkg.dev = ships.key?(key) ? false : (dev.key?(key) ? true : pkg.dev)
        pkg.parents = parents.key?(key) ? parents[key].uniq : []
      end
    end

    # bun.lock (Bun 1.2+, JSON with trailing commas). The older binary bun.lockb cannot be read.
    def parse_bun(text, path, source)
      if path.end_with?(".lockb")
        return Manifest.new(path: path, kind: :bun, packages: [], unpinned: [],
                            error: "bun.lockb is a binary file; run `bun install --save-text-lockfile` (Bun 1.1.39+) to write bun.lock, which is read")
      end

      data = JSON.parse(text.gsub(/,(\s*[}\]])/, '\1'))
      pkg_json = package_json(source, path)
      ws = data.dig("workspaces", "") || {}
      pkg_json = { "dependencies" => ws["dependencies"], "devDependencies" => ws["devDependencies"] } if pkg_json.empty?
      parents = Hash.new { |h, k| h[k] = [] }
      list = (data["packages"] || {}).map do |key, info|
        spec = Array(info).first.to_s
        at = spec.rindex("@")
        next if at.nil? || at.zero?

        name = spec[0, at]
        version = spec[(at + 1)..-1]
        next unless version =~ /\A\d/

        deps = Array(info)[2].is_a?(Hash) ? (Array(info)[2]["dependencies"] || {}).keys : []
        deps.each { |d| parents[d] << name }
        sri = Array(info)[3]
        [key, name, version, sri.is_a?(String) && sri =~ /\Asha\d+-/ ? sri : nil, hosts_in(Array(info)[1])]
      end.compact
      packages = list.map do |key, name, version, sri, hosts|
        pkg = js_package(name, version, path, pkg_json)
        pkg.direct = false if key != name
        pkg.integrity = sri
        pkg.hosts = hosts
        pkg
      end
      packages.each { |p| p.parents = parents[p.name].uniq }
      Manifest.new(path: path, kind: :bun, packages: dedupe(packages), unpinned: [], error: nil)
    end

    # The host in the address a lockfile gives for a package, as a list; empty when it gives none (npm's registry).
    def hosts_in(address)
      address.to_s =~ %r{\A(?:[a-z]+\+)?[a-z]+://(?:[^/@]*@)?([^/:]+)}i ? [Regexp.last_match(1).downcase] : []
    end

    def package_json(source, lock_path)
      dir = File.dirname(lock_path)
      text = source && source.read(dir == "." ? "package.json" : File.join(dir, "package.json"))
      text ? JSON.parse(text) : {}
    rescue JSON::ParserError
      {}
    end

    def js_package(name, version, path, pkg_json)
      prod = (pkg_json["dependencies"] || {}).key?(name)
      dev = (pkg_json["devDependencies"] || {}).key?(name)
      Package.new(name: name, version: version, ecosystem: "npm", lockfile: path, direct: prod || dev,
                  dev: dev && !prod ? true : (prod ? false : nil), parents: [], origin: :lockfile)
    end

    # ---------------------------------------------------------------- Python

    def parse_requirements(text, path, _source)
      packages = []
      unpinned = []
      text.each_line do |raw|
        line = raw.sub(/\s#.*/, "").strip
        next if line.empty? || line.start_with?("#", "-", "git+", "http")

        if line =~ /\A([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;,]+)/
          packages << Package.new(name: Regexp.last_match(1), version: Regexp.last_match(3), ecosystem: "PyPI",
                                  lockfile: path, direct: true, dev: path =~ /dev|test/ ? true : false, parents: [],
                                  origin: :lockfile)
        elsif line =~ /\A([A-Za-z0-9][A-Za-z0-9._-]*)/
          unpinned << line[0, 80]
        end
      end
      Manifest.new(path: path, kind: :requirements, packages: packages, unpinned: unpinned, error: nil)
    end

    def parse_poetry(text, path, _source)
      packages = text.split(/^\[\[package\]\]\s*$/).drop(1).map do |block|
        name = block[/^name\s*=\s*"([^"]+)"/, 1]
        version = block[/^version\s*=\s*"([^"]+)"/, 1]
        cat = block[/^category\s*=\s*"([^"]+)"/, 1]
        next unless name && version

        Package.new(name: name, version: version, ecosystem: "PyPI", lockfile: path, direct: nil,
                    dev: cat == "dev", parents: [], origin: :lockfile)
      end.compact
      Manifest.new(path: path, kind: :poetry, packages: packages, unpinned: [], error: nil)
    end

    # uv.lock (TOML): one [[package]] table per package. The project itself (source = virtual/editable) is
    # left out; its dependencies are the direct ones, and those only in its dev-dependencies count as dev.
    def parse_uv(text, path, _source)
      blocks = text.split(/^\[\[package\]\]\s*$/).drop(1)
      deps_in = lambda do |block, header|
        part = block[/^#{Regexp.escape(header)}\s*=\s*\[(.*?)^\]/m, 1].to_s
        part.scan(/{\s*name\s*=\s*"([^"]+)"/).flatten
      end
      roots = []
      packages = []
      parents = Hash.new { |h, k| h[k] = [] }
      blocks.each do |block|
        name = block[/^name\s*=\s*"([^"]+)"/, 1]
        version = block[/^version\s*=\s*"([^"]+)"/, 1]
        next unless name

        main = deps_in.call(block, "dependencies")
        main.each { |d| parents[d.downcase] << name }
        if block =~ /^source\s*=\s*{\s*(virtual|editable)\s*=/
          dev_part = block.split(/^\[package\.dev-dependencies\]\s*$/, 2)[1].to_s.split(/^\[/, 2).first.to_s
          roots << { main: main, dev: dev_part.scan(/{\s*name\s*=\s*"([^"]+)"/).flatten }
          next
        end
        packages << [name, version] if version
      end
      main_names = roots.flat_map { |r| r[:main] }.map(&:downcase)
      dev_names = roots.flat_map { |r| r[:dev] }.map(&:downcase) - main_names
      list = packages.map do |name, version|
        key = name.downcase
        Package.new(name: name, version: version, ecosystem: "PyPI", lockfile: path,
                    direct: main_names.include?(key) || dev_names.include?(key),
                    dev: dev_names.include?(key) ? true : nil, parents: parents[key].uniq, origin: :lockfile)
      end
      Manifest.new(path: path, kind: :uv, packages: list, unpinned: [], error: nil)
    end

    # Beside a SHA-pinned action whose version is not written down.
    NO_VERSION = "(commit, no version comment)"

    # GitHub Actions workflows and composite actions: every `uses: owner/repo@ref`. An exact version tag
    # (v4.1.7) is checked against OSV.dev's "GitHub Actions" advisories, and so is a commit SHA with its version
    # in the comment beside it (`@<sha> # v4.1.7`, as Dependabot and Renovate write it). A moving tag (v4, main)
    # and a SHA with no version are listed as not checked. Local (./) and docker:// steps are skipped.
    def parse_github_actions(text, path, _source)
      packages = []
      unpinned = []
      text.scan(/^\s*-?\s*uses:\s*["']?([^\s"'#]+)["']?(?:[ \t]+#([^\n]*))?/).uniq.each do |ref, comment|
        next if ref.start_with?("./", "docker://")

        action, version = ref.split("@", 2)
        next unless version && action =~ %r{\A[\w.-]+/[\w.-]+}

        name = action.split("/").first(2).join("/")
        sha = version =~ /\A(\h{40}|\h{64})\z/
        exact = sha ? comment.to_s[/(?<![\w.])v?(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)/, 1] : version[/\Av?(\d+\.\d+\.\d+)\z/, 1]
        if exact
          packages << Package.new(name: name, version: exact, ecosystem: "GitHub Actions", lockfile: path,
                                  direct: true, dev: nil, parents: [], origin: :github_action, note: ref)
        else
          unpinned << (sha ? "#{action}@#{version[0, 12]} #{NO_VERSION}" : ref)
        end
      end
      # One package per action and version; its note keeps every path used (owner/repo/init, owner/repo/analyze).
      packages.group_by(&:key).each_value { |same| same.each { |p| p.note = same.map(&:note).uniq.join(", ") } if same.size > 1 }
      Manifest.new(path: path, kind: :github_actions, packages: dedupe(packages), unpinned: unpinned, error: nil)
    end

    def parse_pipfile(text, path, _source)
      data = JSON.parse(text)
      packages = %w[default develop].flat_map do |sec|
        (data[sec] || {}).map do |name, info|
          v = info.is_a?(Hash) ? info["version"].to_s.sub(/\A==/, "") : nil
          next if v.nil? || v.empty?

          Package.new(name: name, version: v, ecosystem: "PyPI", lockfile: path, direct: nil,
                      dev: sec == "develop", parents: [], origin: :lockfile)
        end.compact
      end
      Manifest.new(path: path, kind: :pipfile, packages: packages, unpinned: [], error: nil)
    end

    def dedupe(packages)
      packages.group_by(&:key).map do |_, list|
        first = list.first
        first.direct = list.any?(&:direct)
        first.dev = list.all? { |p| p.dev == true } ? true : (list.any? { |p| p.dev == false } ? false : nil)
        first.parents = list.flat_map { |p| Array(p.parents) }.uniq
        first.integrity ||= list.map(&:integrity).compact.first
        first
      end
    end
  end
end
