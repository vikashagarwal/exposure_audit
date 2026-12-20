# frozen_string_literal: true

require "rubygems"

module ExposureAudit
  # JavaScript and CSS libraries that Rails apps load without a package-manager lockfile:
  #
  #   importmap   config/importmap.rb pins (Rails 7/8 import maps): `pin "x", to: "...npm:x@1.2.3/..."`,
  #               `pin "x" # @1.2.3` (vendored by `bin/importmap pin`), and the files in vendor/javascript.
  #   cdn         <script src> / <link href> / javascript_include_tag / stylesheet_link_tag pointing at a CDN
  #               (jsdelivr, unpkg, cdnjs, code.jquery.com, esm.sh, jspm, stackpath/maxcdn bootstrap ...).
  #   asset gems  gems that ship JS/CSS for Sprockets or Propshaft (jquery-rails, bootstrap, bootstrap-sass,
  #               jquery-ui-rails, select2-rails, momentjs-rails, ...): the library version inside the gem is
  #               read from the installed gem's own files, since a RubyGems advisory never covers it.
  #
  # Webpacker, Shakapacker, jsbundling-rails and cssbundling-rails install from package.json and a lockfile,
  # which Lockfiles already reads; files copied into app/assets, vendor/assets or public are VendoredJs's.
  module Assets
    CDN_PATTERNS = [
      # jsdelivr / unpkg / esm.sh / skypack / jspm:  .../npm/name@1.2.3/...  .../name@1.2.3/...
      %r{(?:cdn\.jsdelivr\.net/npm/|unpkg\.com/|esm\.sh/(?:v\d+/)?|cdn\.skypack\.dev/|ga\.jspm\.io/npm:|jspm\.dev/(?:npm:)?)(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)@(\d+\.\d+\.\d+[\w.-]*)}i,
      # cdnjs: /ajax/libs/name/1.2.3/
      %r{cdnjs\.cloudflare\.com/ajax/libs/([\w.-]+)/(\d+\.\d+\.\d+[\w.-]*)/}i,
      # code.jquery.com/jquery-3.5.1.min.js, code.jquery.com/ui/1.12.1/jquery-ui.js
      %r{code\.jquery\.com/(jquery)-(\d+\.\d+\.\d+)}i,
      %r{code\.jquery\.com/(ui)/(\d+\.\d+\.\d+)/}i,
      # Google hosted libraries: ajax.googleapis.com/ajax/libs/jquery/3.5.1/
      %r{ajax\.googleapis\.com/ajax/libs/([\w.-]+)/(\d+\.\d+\.\d+)/}i,
      # Bootstrap CDN: stackpath.bootstrapcdn.com/bootstrap/4.5.2/, maxcdn.bootstrapcdn.com/bootstrap/3.3.7/
      %r{(?:stackpath|maxcdn|netdna)\.bootstrapcdn\.com/(bootstrap|font-awesome)/(\d+\.\d+\.\d+)/}i
    ].freeze
    # CDN names that differ from the npm name.
    CDN_NAMES = { "ui" => "jquery-ui", "jqueryui" => "jquery-ui", "jquery-ui-dist" => "jquery-ui", "font-awesome" => "font-awesome",
                  "datatables" => "datatables.net", "moment.js" => "moment", "lodash.js" => "lodash", "underscore.js" => "underscore",
                  "twitter-bootstrap" => "bootstrap", "Chart.js" => "chart.js", "select2" => "select2", "dompurify" => "dompurify" }.freeze
    VIEW_GLOBS = %w[*.erb *.haml *.slim *.html *.rb *.js *.jsx *.ts *.tsx *.css *.scss].freeze
    ASSET_DIRS = %w[vendor/assets app/assets lib/assets app/javascript].freeze

    module_function

    # Manifests for every source found: [importmap, cdn, asset gems] (empty ones are left out).
    def find(source, manifests, config)
      [importmap(source), cdn(source, config), asset_gems(manifests)].compact.reject { |m| m.packages.empty? && m.unpinned.empty? }
    end

    # ---------------------------------------------------------------- import maps

    def importmap(source)
      paths = source.files.select { |f| f =~ %r{(\A|/)config/importmap\.rb\z} }
      return nil if paths.empty?

      packages = []
      unpinned = []
      paths.each do |path|
        base = File.dirname(File.dirname(path))
        source.read(path).to_s.each_line do |line|
          line = line.chomp
          next unless line =~ /\A\s*pin\s+["']([^"']+)["'](.*)\z/

          name = Regexp.last_match(1)
          rest = Regexp.last_match(2)
          url = rest[/to:\s*["']([^"']+)["']/, 1].to_s
          version = rest[/#\s*@(\d+\.\d+\.\d+[\w.-]*)/, 1] ||
                    url[/(?:npm:|\/)#{Regexp.escape(name)}@(\d+\.\d+\.\d+[\w.-]*)/, 1]
          npm = url[/(?:npm:|npm\/|unpkg\.com\/|esm\.sh\/)(@?[a-z0-9][\w.-]*(?:\/[\w.-]+)?)@\d/i, 1] || name
          if version.nil? && url.empty?
            vendored = File.join(base == "." ? "" : base, "vendor/javascript/#{name}.js").sub(%r{\A/}, "")
            version = VendoredJs.version_in(source.head(vendored).to_s, npm) if source.files.include?(vendored)
          end
          next if local_pin?(name, url)

          if version
            packages << Package.new(name: npm_root(npm), version: version, ecosystem: "npm",
                                    lockfile: path, direct: true, dev: false, parents: [], origin: :importmap,
                                    note: "pinned in #{path}#{url.empty? ? '' : " (#{url[0, 80]})"}")
          else
            unpinned << "#{name}#{url.empty? ? '' : " (#{url[0, 60]})"}"
          end
        end
      end
      Manifest.new(path: paths.join(", "), kind: :importmap, packages: packages, unpinned: unpinned, error: nil)
    end

    # "lodash/debounce" -> "lodash", "@hotwired/stimulus/x" -> "@hotwired/stimulus"
    def npm_root(name)
      parts = name.split("/")
      name.start_with?("@") ? parts.first(2).join("/") : parts.first
    end

    # pin "application", pin_all_from "app/javascript/controllers": the app's own files, not packages.
    def local_pin?(name, url)
      return false if url =~ %r{\Ahttps?://}

      name == "application" || name.start_with?("controllers") || url.start_with?("/", "./") || url.end_with?(".js") && !url.include?("@")
    end

    # ---------------------------------------------------------------- CDN tags

    def cdn(source, config)
      hosts = "jsdelivr|unpkg|cdnjs|code\\.jquery|ajax\\.googleapis|bootstrapcdn|esm\\.sh|skypack|jspm"
      hits = source.grep("(#{hosts})", dirs: ["."], globs: VIEW_GLOBS, limit: 2000)
      found = {}
      hits.each do |path, line, text|
        next if config.excluded?(path) || path =~ %r{(\A|/)config/importmap\.rb\z} || path =~ %r{(\A|/)(node_modules|spec|test|docs?|\.claude|\.github)/|[.-]min\.js\z|\.map\z}

        CDN_PATTERNS.each do |re|
          text.scan(re).each do |name, version|
            npm = CDN_NAMES.fetch(name, CDN_NAMES.fetch(name.downcase, name.downcase))
            npm = npm_root(npm)
            pkg = found["#{npm}|#{version}"] ||= Package.new(name: npm, version: version, ecosystem: "npm", lockfile: path, direct: true,
                                                            dev: false, parents: [], origin: :cdn, note: [])
            pkg.note << "#{path}:#{line}" if pkg.note.size < 5
          end
        end
      end
      return nil if found.empty?

      found.each_value { |p| p.note = "loaded from a CDN in #{p.note.join(', ')}" }
      Manifest.new(path: "(CDN script and stylesheet tags)", kind: :cdn, packages: found.values, unpinned: [], error: nil)
    end

    # ---------------------------------------------------------------- asset gems

    # Gem name => npm name, for gems whose version is the library's own version.
    SAME_VERSION = { "bootstrap" => "bootstrap", "bootstrap-sass" => "bootstrap", "font-awesome-sass" => "@fortawesome/fontawesome-free",
                     "foundation-rails" => "foundation-sites", "materialize-sass" => "materialize-css",
                     "chartkick" => nil }.freeze

    def asset_gems(manifests)
      packages = []
      unpinned = []
      manifests.select { |m| m.kind == :gemfile_lock }.each do |m|
        m.packages.each do |gem|
          next unless (npm = SAME_VERSION[gem.name]) || asset_gem_name?(gem.name)

          if npm
            # bootstrap-sass 3.4.1 ships Bootstrap 3.4.1; a 4th segment is the gem's own patch.
            packages << Package.new(name: npm, version: gem.version.split(".").first(3).join("."), ecosystem: "npm", lockfile: m.path,
                                    direct: gem.direct, dev: gem.dev, parents: [gem.name], origin: :asset_gem,
                                    note: "inside the #{gem.name} #{gem.version} gem (#{m.path})")
            next
          end
          found = libraries_in_installed_gem(gem)
          if found.nil?
            unpinned << "#{gem.name} #{gem.version} (gem not installed here: run inside `bundle exec` after `bundle install` to read the library versions it ships)"
          else
            found.each do |name, version, file|
              packages << Package.new(name: name, version: version, ecosystem: "npm", lockfile: m.path, direct: gem.direct, dev: gem.dev,
                                      parents: [gem.name], origin: :asset_gem, note: "inside the #{gem.name} #{gem.version} gem (#{file})")
            end
          end
        end
      end
      return nil if packages.empty? && unpinned.empty?

      Manifest.new(path: "(JavaScript and CSS inside asset gems)", kind: :asset_gem, packages: packages.uniq { |p| [p.name, p.version, p.parents] },
                   unpinned: unpinned, error: nil)
    end

    # Gems that ship front-end assets by convention: *-rails / *-sass wrappers of a JS library.
    def asset_gem_name?(name)
      name =~ /\A(jquery|jquery-ui|select2|momentjs|moment|lodash|underscore|backbone|handlebars|chosen|datatables|ckeditor|tinymce|summernote|
                  fullcalendar|highcharts|chart-js|chartjs|d3|leaflet|dropzonejs|fancybox|bootstrap-datepicker|bootstrap-select|
                  sweetalert2?|toastr|clipboard|pickadate|selectize|tether|popper_js|swiper|dompurify|marked)[\w-]*-(rails|sass|source)\z/x ||
        %w[jquery-rails jquery-ui-rails rails-assets-jquery popper_js].include?(name)
    end

    # [[npm name, version, file]] read from the banners of the installed gem's asset files.
    def libraries_in_installed_gem(gem)
      spec = Gem::Specification.find_all_by_name(gem.name).find { |s| s.version.to_s == gem.version.to_s }
      return nil unless spec

      files = ASSET_DIRS.flat_map { |d| Dir.glob(File.join(spec.full_gem_path, d, "**", "*.js")) }
      files.flat_map do |file|
        text = File.open(file, "rb") { |f| f.read(20_000) }.to_s.force_encoding("UTF-8").scrub
        VendoredJs::LIBRARIES.map do |name, _hint, re|
          m = text.match(re) or next
          [name, m.captures.compact.first, file.sub("#{spec.full_gem_path}/", "")]
        end.compact
      end.uniq { |n, v, _| [n, v] }
    rescue StandardError
      nil
    end
  end
end
