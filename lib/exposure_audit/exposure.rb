# frozen_string_literal: true

module ExposureAudit
  # Works out whether the app really uses a vulnerable package:
  #   Yes           the app's own code loads it, and it ships (not dev/test only)
  #   Likely        it ships, but no use of the vulnerable part was found in the app's own code (it sits inside another
  #                 package, is declared but not imported, or the part the advisory names is not called)
  #   Unlikely      only development / test tooling, build tools or CI use it
  #   Needs review  cannot tell from the code (runtimes, unpinned Python, unknown structure)
  class Exposure
    CODE_DIRS_RUBY = %w[app lib config engines components packs vendor/gems vendor/plugins].freeze
    SOURCE_GLOBS_JS = %w[*.js *.jsx *.ts *.tsx *.mjs *.cjs *.vue *.svelte *.erb].freeze
    # A lockfile under one of these folders (or a dot folder, such as .github or .yarn) belongs to a maintenance, CI or
    # build script, not the running app.
    TOOLING_DIR = %r{(\A|/)(\.[^/.][^/]*|script|scripts|bin|tools?|ops|deploy|docs?|spec|test|tests|e2e|cypress|playwright)(/|\z)}.freeze
    # npm packages that only run at build, lint or test time: what they pull in does not ship to browsers.
    BUILD_TOOL = /\A(eslint|@eslint\/|@typescript-eslint\/|webpack|@webpack-cli\/|babel|@babel\/|rimraf|jest|@jest\/|typescript|ts-node|sass|node-sass|postcss|autoprefixer|gulp|grunt|karma|mocha|chai|prettier|stylelint|terser|uglify|rollup|@rollup\/|vite|esbuild|nodemon|@types\/|critical|puppeteer|cypress|playwright|@playwright\/|nyc|husky|lint-staged|css-loader|style-loader|sass-loader|babel-loader|mini-css-extract-plugin|html-webpack-plugin|copy-webpack-plugin|clean-webpack-plugin|cross-env|npm-run-all|concurrently|patch-package|@svgr\/|@?storybook|@tailwindcss\/|tailwindcss|postcss-|@vitejs\/|vite-plugin|standard\z|ospec\z|oxlint|@knapsack-pro\/|@sentry\/[a-z-]*plugin|[a-z-]+-loader\z|[a-z-]+-webpack-plugin\z|daisyui\z|@rails\/webpacker\z|shakapacker\z)/.freeze
    # Words too common to prove the app calls the vulnerable part.
    GENERIC_SYMBOLS = %w[Object.prototype Array.prototype Function.prototype __proto__ prototype constructor innerHTML
                         document.write eval JSON.parse toString valueOf undefined function hasOwnProperty].freeze
    # A line that is only a comment (Ruby, JavaScript, CSS, HTML, ERB): it can name code without calling it.
    COMMENT_LINE = %r{\A\s*(#|//|/?\*|<!--|<%#)}.freeze
    # Rails settings that production never loads.
    NOT_PRODUCTION = %r{(\A|/)config/environments/(development|test)\.rb\z}.freeze
    # Files that are themselves a library copy or a built bundle, not code the app's developers wrote.
    LIBRARY_FILE = %r{(\A|/)(\.yarn|vendor|node_modules|dist|build|public/packs|public/assets|archive|plugins|libs?/js|libs|third[-_]?party|spec|test|__tests__)/|[.-]min\.js\z|\.(test|spec|stories|story)\.[a-z]+\z|\.bundle\.|\.chunk\.|\.map\z}.freeze
    # The same folders and files as git pathspec globs, so the search for advisory-named code never reads
    # them (LIBRARY_FILE and TOOLING_DIR still decide; these only skip files those would throw away).
    SKIP_FOR_NAMED = (%w[vendor node_modules dist build archive plugins lib/js libs third-party third_party thirdparty
                         spec test tests __tests__ script scripts bin tool tools ops deploy .claude .github .circleci .yarn .storybook
                         doc docs e2e cypress playwright].map { |d| "**/#{d}/**" } +
                      %w[public/packs/** public/assets/** **/*.min.js **/*-min.js **/*.bundle.* **/*.chunk.* **/*.map]).freeze

    # Names in a Python advisory that say nothing about the package: built-in types and the standard library
    # (`str.format`, `os.path`), and file names (`setup.py`).
    PYTHON_BUILTINS = %w[str bytes bytearray dict list tuple set int float object type self cls os sys re json io subprocess
                         pickle socket ssl urllib http logging pathlib shutil tempfile zipfile tarfile xml html email
                         hashlib hmac random string typing collections functools itertools asyncio threading].freeze
    PYTHON_FILE_NAME = /\.(py|pyc|txt|cfg|toml|ini|json|ya?ml|html?|md|rst|sh|exe|dll|so|zip|tar|gz|com|org|io)\z/i.freeze

    # Ruby's own classes, and JavaScript's and Node's own objects: an advisory names them in passing (`File.join`,
    # `Object.keys`, `path.resolve`), so finding them in the app proves nothing.
    RUBY_OWN = %w[Array BasicObject Base64 Benchmark BigDecimal CGI CSV Class Comparable Date DateTime Digest Dir ENV ERB Encoding
                  Enumerable Errno Etc Fiber File FileUtils Float GC Hash IO IPAddr Integer JSON Kernel Logger Marshal Method Module
                  Monitor Mutex Net Object ObjectSpace Open3 OpenSSL Pathname Proc Process Psych Queue Ractor Random Rational Regexp Resolv
                  Ruby RubyVM SecureRandom Set Shellwords Signal Socket String StringIO Struct Symbol TCPServer TCPSocket Tempfile
                  Thread Time Timeout URI YAML Zlib Rails Gem Bundler].freeze
    JS_OWN = %w[Array ArrayBuffer Atomics BigInt Boolean Buffer DataView Date Document Element Error Function Headers Infinity Intl JSON
                Map Math Node NodeList Number Object Promise Proxy RangeError Reflect RegExp Request Response Set String Symbol
                TypeError URL URLSearchParams Uint8Array WeakMap Worker XMLHttpRequest arguments child_process console crypto
                document err error event exports fs globalThis http https location module navigator net os path process
                querystring req request res response self stream str this tls url util value window zlib].freeze
    # `example.com`, `google.example.org`, `package.json`: host and file names, not code.
    HOST_OR_FILE = /(\A|\.)(example|invalid|localhost)(\.|\z)|\.(com|org|net|io|dev|example|test|local|json|js|cjs|mjs|ts|rb|html?|css|ya?ml|md|lock|txt|zip|tar|tgz|gz|svg|xml)\z/i.freeze
    # The parts of Rails: their helpers are called in views and models without naming a class.
    RAILS_PARTS = %w[rails railties actionpack actionview actionmailer actioncable actiontext activestorage activerecord activemodel
                     activesupport activejob rails-html-sanitizer].freeze
    # What handles every request before, or without, the app's own code: not being named there says little.
    EVERY_REQUEST = (%w[rack rack-session puma unicorn passenger falcon thin webrick] +
                     %w[rails railties actionpack actionview activesupport activerecord activestorage]).freeze
    # JavaScript objects that advisories write in examples (`config.headers`, `options.path`): any app has them.
    JS_EXAMPLE_OBJECT = /\A(\w*[cC]onfig|\w*[oO]ptions|opts|settings|props|params|args|descriptor|entry|utils?|node|obj|instance|ctx|context)\z/.freeze
    # Words with an underscore that many apps have for their own purposes: a column, a parameter, a setting.
    EVERYDAY_WORDS = %w[secret_key_base access_token refresh_token auth_token api_key client_id client_secret redirect_uri redirect_url
                        content_type content_length file_name file_path user_agent user_id remote_ip].freeze
    # The app's own request and response, which every controller has: `response.redirect_url` is not Devise's method.
    CONTROLLER_OBJECT = /\b(request|response|params|session|cookies|headers|flash)&?\.\z/.freeze
    # Parts of Devise that a model turns on by name: `devise :confirmable`.
    DEVISE_MODULES = "confirmable|lockable|omniauthable|recoverable|registerable|rememberable|timeoutable|trackable|validatable"
    # Gems whose `require` name is not the gem's own name.
    REQUIRE_AS = { "rubyzip" => "zip", "pdf-reader" => "pdf/reader", "ruby-saml" => "onelogin/ruby-saml", "ruby-openid" => "openid" }.freeze

    # Gems whose code has another name than the gem.
    CALLED = { "psych" => "yaml", "bcrypt" => "has_secure_password" }.freeze

    def initialize(source, manifests)
      @source = source
      @manifests = manifests
      @groups = manifests.select { |m| m.respond_to?(:gem_groups) }.map { |m| [m.path, m.gem_groups] }.to_h
      @platforms = manifests.select { |m| m.respond_to?(:platforms) }.map { |m| [m.path, m.platforms] }.to_h
      @rails_bundler_require = !source.grep("Bundler\\.require", dirs: ["config"], limit: 1).empty?
      @by_lockfile = manifests.map { |m| [m.path, m.packages.group_by(&:name)] }.to_h
    end

    def assess(finding)
      return runtime(finding) if finding.kind == :runtime
      return { verdict: "Yes", reason: "Brakeman found this in the app's own code.", evidence: [] } if finding.kind == :code

      results = finding.affects.map { |a| assess_one(a) }
      base = results.min_by { |r| EXPOSURE_ORDER.fetch(r[:verdict], 2) } || { verdict: "Needs review", reason: "", evidence: [] }
      java_only(finding, base) || named_code_check(finding, base)
    end

    # Names of the vulnerable code the advisory mentions: `Foo::Bar`, `obj.method()`, `getSemanticHTML`.
    def named_symbols(finding)
      read = AdvisoryNames.read(finding.summary, finding.details)
      all = read[:all] - read[:unaffected]
      # `Node#[]=` cannot be searched for, but it says that a mere `Node` is not what the advisory is about.
      operators = all.grep(/[.#]\[\]=?\z/).map { |t| t.split(/[.#]/).first }
      # With nothing else to go by, a recommended name or that class still shows which part of the package it is about.
      [all - operators - read[:advised], all - operators, all | operators].each do |some|
        names = usable_names(some, finding)
        return names.first(8) if names.any?
      end
      # A long advisory names the setting that turns the flaw on further down. Only that: other names there are often internal ones.
      usable_names(AdvisoryNames.settings("#{finding.details}#{finding.more}").keys, finding).first(8)
    end

    # Only the names that belong to the vulnerable package itself.
    def own_names(names, finding)
      finding.affects.any? { |a| a[:ecosystem] == "RubyGems" } ? own_ruby_names(names, finding) : own_js_names(names)
    end

    private
      # An advisory on the Java build of a gem, in an app that runs on standard Ruby.
      def java_only(finding, base)
        return nil unless finding.kind == :package && base[:verdict] != "Unlikely" && finding.affects.all? { |a| a[:ecosystem] == "RubyGems" }
        gems = finding.affects.map { |a| a[:package] }.uniq
        listed = AdvisoryDb.gems_for(finding.all_ids).select { |e| gems.include?(e[:gem]) }
        marked = listed.any? && listed.all? { |e| e[:platform] == "jruby" } # by the people who keep the ruby-advisory-db
        return nil unless marked || JRuby.only?(finding)

        why = JRuby.not_used(@platforms, finding.affects.map { |a| a[:lockfile] }.uniq) do
          @names_jruby = JRuby.named_in_setup?(@source) if @names_jruby.nil? # once: with --ref every file read is a git call
          @names_jruby
        end
        return nil unless why

        { verdict: "Unlikely", why: :environment, evidence: [],
          reason: "The advisory is about JRuby only, and the app runs on standard Ruby (#{why})." }
      end

      def usable_names(all, finding)
        pkgs = finding.affects.map { |a| a[:package].to_s.downcase }
        ruby = finding.affects.any? { |a| a[:ecosystem] == "RubyGems" }
        found = all.select do |t|
          t =~ AdvisoryNames::NAME && (t !~ /[!?=]\z/ || (ruby && ruby_method?(t, pkgs))) && !pkgs.include?(t.downcase) &&
            (t.include?("::") || t.include?(".") || t.include?("#") || t.length >= 8) &&
            !GENERIC_SYMBOLS.include?(t) && !GENERIC_SYMBOLS.include?(t.split(/\.|#/).last) && t !~ /\A(Object|Array|Function)\.prototype\b/
        end
        # `public_send` or `Authorization` alone matches ordinary app code. When the advisory also names the
        # library's own code (`ImageProcessing::Vips`, `_.template`), only those names decide.
        qualified = found.select { |t| t =~ /::|\.|#/ }
        names = qualified.empty? ? found : qualified
        return own_names(names, finding) unless python_only?(finding)

        names.reject { |t| t =~ PYTHON_FILE_NAME || (t.include?(".") && PYTHON_BUILTINS.include?(t.split(".").first)) }
      end

      # `Foo::Bar#baz=`, `authorize!`; not `Symbol#blank?`, nor an option written `cert=`.
      def ruby_method?(name, gems)
        return name !~ /=\z/ unless name =~ /[.#]/

        !RUBY_OWN.include?(name[/\A\w+/]) || gems.any? { |g| squash(name).start_with?(squash(g)) }
      end

      def own_ruby_names(names, finding)
        gems = finding.affects.map { |a| squash(a[:package]) }.uniq
        names = names.select do |t|
          next t =~ /_|[a-z][A-Z]/ && !EVERYDAY_WORDS.include?(t) unless t =~ /::|\.|#/
          next false if t !~ /\A[A-Z]/ || t =~ HOST_OR_FILE || t =~ /(Error|Exception)\z/

          root = squash(t.split(/::|\.|#/).first)
          # `Net::IMAP` is net-imap's although Ruby owns `Net`; `Nokogiri::HTML5` in an advisory on another gem is not.
          next gems.any? { |g| squash(t).start_with?(g) } if RUBY_OWN.include?(t[/\A\w+/])

          gems.include?(root) || !locked_names.include?(root)
        end
        # `URI.new(user: x)` sets the same thing as `uri.user = x`.
        setters = names.grep(/#\w+=\z/).map { |t| "#{t.split('#').first}.new" }
        others = names.reject { |t| t =~ /\.(new|parse|open|call)\z/ && !setters.include?(t) }
        names = others if others.any? { |t| t =~ /[.#]/ }
        # `Zip::File#read` says more than `Zip::File`: with a method named, the class alone is not enough.
        with_method = names.select { |t| t =~ /[a-z]/ && t =~ /[.#]/ }.map { |t| t.split(/[.#]/).first }
        names - with_method
      end

      def own_js_names(names)
        names.reject do |t|
          root, last = t.split(/\.|#/).values_at(0, -1)
          t =~ HOST_OR_FILE || (t =~ /\.|#/ && JS_OWN.include?(root)) ||
            (root =~ JS_EXAMPLE_OBJECT && (last.length < 9 || last !~ /[a-z][A-Z]/))
        end
      end

      def squash(name)
        name.to_s.downcase.gsub(/[^a-z0-9]/, "")
      end

      # moment.js, moment and Moment are one name.
      def js_name(name)
        squash(name).sub(/(js|es)\z/, "")
      end

      def locked_names
        @locked_names ||= @manifests.flat_map(&:packages).select { |p| p.ecosystem == "RubyGems" }.map { |p| [squash(p.name), true] }.to_h
      end

      def python_only?(finding)
        finding.affects.any? && finding.affects.all? { |a| a[:ecosystem] == "PyPI" }
      end

      # When the advisory names the vulnerable function or class, look for it in the app's own code:
      # found -> really exposed (with the line); not found -> the package is there but the app does not call it.
      def named_code_check(finding, base)
        return base unless finding.kind == :package && %w[Yes Likely].include?(base[:verdict])

        symbols = named_symbols(finding)
        off = devise_modules_off(finding)
        return devise_verdict(base, off, symbols) if off.any?
        return no_names(base, finding) if symbols.empty?
        return python_code_check(finding, base, symbols) if python_only?(finding)

        ruby = finding.affects.any? { |a| a[:ecosystem] == "RubyGems" }
        # [symbol, regex, the plain text every match holds]
        wanted = symbols.map do |sym|
          # The whole name (`_.flatten`, `jQuery.globalEval`); the last part alone only when it is long and
          # distinctive (`drilldown.breadcrumbs` set as an option is written `breadcrumbs:`).
          last = sym.split(/\.|#|::/).last.to_s
          if ruby && sym =~ /[.#]\w+=\z/
            # a setter: `Addressable::URI#origin=` is written `uri.origin = x`, `Pagy::I18n.locale=` with its class
            word = last.chomp("=")
            owner = sym.include?("#") ? "\\." : "(^|[^A-Za-z0-9_$:.])(::)?#{Regexp.escape(sym[/\A.*\./])}"
            [sym, "#{owner}#{word}[[:space:]]*(\\|\\||&&)?=(?![=~>])", word]
          elsif ruby && sym.include?("#")
            # `.match` is not `.match?`, and `&redirect_url=` in an address is not a call
            call = sym.split("#").last
            [sym, "(\\.|&:)#{Regexp.escape(call)}(?![A-Za-z0-9_?!])", call]
          elsif ruby && sym =~ /\A[a-z_]\w*[!?]\z/
            [sym, "(^|[^A-Za-z0-9_$])#{Regexp.escape(sym)}", sym]
          elsif sym.include?("::") || ruby
            # Not the tail of a longer namespace (Signet::OAuth2::Client is not OAuth2::Client); a leading :: is fine.
            [sym, "(^|[^A-Za-z0-9_$:]|(?<![A-Za-z0-9_$])::)#{Regexp.escape(sym.sub('#', '.'))}(?!::[A-Z])([^A-Za-z0-9_$]|$)", sym.sub("#", ".")]
          elsif sym.include?(".") && (sym =~ /\A[A-Z_$]/ || finding.affects.any? { |a| js_name(a[:package]) == js_name(sym.split(".").first) })
            # a call: jQuery.extend(...), _.flatten(...)
            [sym, "(^|[^A-Za-z0-9_$.])#{Regexp.escape(sym)}[[:space:]]*\\(", sym]
          elsif last.length >= 6
            # an option: drilldown.breadcrumbs / closeText -> `breadcrumbs:` / `closeText:` in an object
            [sym, "(^|[^A-Za-z0-9_$])['\"]?#{Regexp.escape(last)}['\"]?[[:space:]]*:", last]
          end
        end.compact
        vendored = finding.affects.any? { |a| %i[vendored_js bundled_js].include?(a[:origin]) }
        dirs = if ruby then finding.affects.map { |a| File.dirname(a[:lockfile].to_s) }.uniq.flat_map { |d| %w[app lib config].map { |x| d == "." ? x : File.join(d, x) } }
        elsif vendored then ["."]
        else finding.affects.map { |a| File.dirname(a[:lockfile].to_s) }.uniq
        end
        globs = ruby ? ["*.rb", "*.erb", "*.rake"] : SOURCE_GLOBS_JS
        # One plain-text search for all the names, then each name's regex on the lines it found.
        needles = wanted.map(&:last).uniq.sort
        hits = wanted.flat_map do |sym, pattern, needle|
          @source.grep_within(needles, pattern, dirs: dirs, globs: globs, limit: 80, exclude: SKIP_FOR_NAMED, needle: needle)
                 .reject { |path, _, text| path =~ LIBRARY_FILE || path =~ TOOLING_DIR || path =~ NOT_PRODUCTION || library_copy?(path) || text =~ COMMENT_LINE }
                 .reject { |_, _, text| ruby && only_mentioned?(text, sym, finding) }
                 .select { |path, _, text| names_library?(path, sym, finding, ruby, symbols) && (!ruby || right_object?(path, text, sym)) }
                 .first(3)
                 .map { |h| h + [sym] }
        end
        # A copied library: only a copy that pages load (a view, layout or asset list refers to it) counts.
        if hits.any? && finding.affects.all? { |a| a[:origin] == :vendored_js } &&
           Array(base[:evidence]).none? { |p, _, _| p =~ %r{(\A|/)(app/views|app/helpers|config)/|\.html?\z} }
          hits = []
        end
        named_verdict(base, symbols, hits, finding)
      end

      # Nothing to search for: the verdict says how the package is loaded, not that the flaw can be reached. A gem that is
      # only loaded at boot, and that the app's own code never names, is not "used by the app's own code".
      def no_names(base, finding)
        gems = finding.affects.select { |a| a[:ecosystem] == "RubyGems" && a[:origin] == :lockfile }
        every = gems.any? { |a| EVERY_REQUEST.include?(a[:package]) }
        note = "The advisory names no code to look for in the app#{', and this gem works on every request' if every}, so read in it what the flaw needs."
        if !every && base[:verdict] == "Yes" && gems.size == finding.affects.size && gems.none? { |a| app_names_gem?(a) }
          base = base.merge(verdict: "Likely")
          note = "The app's own code never names the gem. #{note}"
        end
        base.merge(reason: "#{base[:reason]} #{note}".strip)
      end

      # Whether the app's own code has the gem's name in any form: `CarrierWave`, `:dalli_store`, `require "zip"`, `ransackable_attributes`.
      def app_names_gem?(affect)
        @app_names_gem ||= {}
        dir = File.dirname(affect[:lockfile].to_s)
        key = [dir, affect[:package]]
        return @app_names_gem[key] if @app_names_gem.key?(key)

        names = [affect[:package].sub(/\Aruby[-_]|[-_]ruby\z|[-_]rails\z/, "").sub(/\Aaws-sdk-.*/, "aws"), REQUIRE_AS[affect[:package]], CALLED[affect[:package]]].compact.uniq
        any = names.map { |n| n.split(%r{[-_/]}).map { |w| w.gsub(/[a-z]/i) { |c| "[#{c.upcase}#{c.downcase}]" } }.join("[-_:/]*") }
        # A short name (`Oj`) is part of many words, so it must stand alone. git finds the plain name much faster than the whole rule.
        whole = "(^|[^A-Za-z0-9])(#{any.zip(names).map { |x, n| n.length < 4 ? "#{x}([^A-Za-z0-9]|$)" : x }.join('|')})"
        # config first: most gems are set up there, and it is small.
        @app_names_gem[key] = [%w[config], CODE_DIRS_RUBY - %w[config]].any? do |some|
          dirs = some.map { |d| dir == "." ? d : File.join(dir, d) }
          @source.grep_within("(#{any.join('|')})", whole, dirs: dirs, globs: %w[*.rb *.erb *.haml *.slim *.rake], limit: nil, exclude: SKIP_FOR_NAMED)
                 .any? { |path, _, text| path !~ LIBRARY_FILE && path !~ TOOLING_DIR && path !~ NOT_PRODUCTION && text !~ COMMENT_LINE }
        end
      end

      # The modules of Devise an advisory is about, when the app turns on none of them. The views that Devise generates
      # and the schema name `unconfirmed_email` in any app, so those names prove nothing without `:confirmable`.
      def devise_modules_off(finding)
        return [] unless finding.affects.any? { |a| a[:package] == "devise" && a[:ecosystem] == "RubyGems" }

        about = finding.summary.to_s.scan(/\b(#{DEVISE_MODULES})\b/i).flatten
        about = finding.details.to_s.scan(/(?:Devise::Models::|`:)(#{DEVISE_MODULES})\b|\b(#{DEVISE_MODULES})`?\s+module\b/i).flatten.compact if about.empty?
        about = about.map(&:downcase).uniq
        about.any? { |m| devise_modules_on.include?(m) } ? [] : about
      end

      # `devise :confirmable`, `%i[lockable confirmable]`, an item of such a list on its own line, `Devise::Models::Confirmable`.
      def devise_modules_on
        @devise_modules_on ||= begin
          any = DEVISE_MODULES.split("|").map { |m| "[#{m[0].upcase}#{m[0]}]#{m[1..-1]}" }.join("|")
          lines = @source.grep(any, globs: ["*.rb"], limit: nil).reject { |path, _, text| text =~ COMMENT_LINE || path =~ %r{(\A|/)(spec|test|tests|features)/} }
          lines.flat_map do |_, _, text|
            listed = text =~ /%[iIwW]\W|\A[\s\w]+\W*\z/ ? text.scan(/\b(#{DEVISE_MODULES})\b/i) : []
            (listed + text.scan(/(?:(?<!:):|Models::)(#{DEVISE_MODULES})\b(?![?!])/i)).flatten.map(&:downcase)
          end.uniq
        end
      end

      def devise_verdict(base, off, symbols)
        names = off.map { |m| "`:#{m}`" }.join(", ")
        base.merge(verdict: "Likely", named: symbols,
                   reason: "The advisory is about Devise's #{names}, which the app's own code does not turn on. #{base[:reason]}".strip)
      end

      # The line names the class or method without using it: `is_a?(Foo::Bar)`, `insert_before Rack::Sendfile, Mine`,
      # `Foo::Bar.prepend(Patch)`, a list of classes, or `response.redirect_url` for another object's method.
      def only_mentioned?(text, sym, finding)
        if sym =~ /[#]/
          return false if finding.affects.any? { |a| EVERY_REQUEST.include?(a[:package]) || RAILS_PARTS.include?(a[:package]) }

          before = text.split(/(?<=\.)#{Regexp.escape(sym.split('#').last.chomp('='))}\b/)
          return before.size > 1 && before[0..-2].all? { |b| b =~ CONTROLLER_OBJECT }
        end
        # `log_requests false` in the app, when the advisory is about `log_requests true`.
        if sym !~ /::|\./
          about = Array(AdvisoryNames.settings("#{finding.details}#{finding.more}")[sym])
          set = text[/\b#{Regexp.escape(sym)}(?:\s*[=:(]\s*|\s+)(true|false|nil)\b/, 1]
          return true if set && about.any? && !about.include?(set)
        end
        return false unless sym =~ /::[A-Z]\w*\z/ && text.include?(sym)
        return true if text =~ /\A\s*[\[(]?\s*(::)?[A-Z][\w:]*\s*(,\s*(::)?[A-Z][\w:]*\s*)+,?\s*[\])]?\s*\z/

        name = "(?:::)?#{Regexp.escape(sym)}(?![\\w:])"
        rest = text.gsub(/\.(insert_before|insert_after|insert|move_before|move_after|swap|delete)[\s(]+#{name}/, "")
                   .gsub(/\b(is_a\?|kind_of\?|instance_of\?|defined\?)[\s(]+#{name}/, "")
                   .gsub(/\b(when|rescue)\s+([A-Z][\w:]*\s*,\s*)*#{name}/, "")
                   .gsub(/#{name}\s*(===|\.(include|prepend|extend|class_eval|module_eval|superclass|name)\b)/, "")
        !rest.include?(sym)
      end

      # A common method (`Zip::File#read`, `Addressable::URI#user=`) is called on many objects: the one here must be
      # named like the class (`zip_file.read`, `uri.user = x`), or come from it (`x = Addressable::URI.parse(y)`).
      def right_object?(path, text, sym)
        receiver, meth = sym.split("#")
        return true if meth.nil? || distinctive?(meth) || text.include?(receiver) || text.include?("&:#{meth}")

        object = text[/(\w+)[?!]?&?\.#{Regexp.escape(meth.chomp('='))}(?!\w)/, 1]
        # `File.read` is a call on Ruby's own class, not on a `Zip::File`.
        return false if object.nil? || object =~ /\A[A-Z]/

        kind = receiver.split("::").last.downcase
        return true if object.downcase.split("_").any? { |w| w.size > 2 && (kind.start_with?(w) || w.start_with?(kind) || w[0, 4] == kind[0, 4]) }

        code_of(path) =~ /\b#{object}\s*(\|\|)?=[^=~\n][^\n]*#{Regexp.escape(receiver)}\b|\b#{Regexp.escape(receiver)}\b[^\n]*\|[^|\n]*\b#{object}\b[^|\n]*\|/ ? true : false
      end

      # `get_input_stream`, not `read`: found almost only where the library is used.
      def distinctive?(meth)
        meth.length >= 10 && meth.include?("_")
      end

      # The file without its comment lines: a comment about Puma does not make `http.verify_mode` Puma's.
      def code_of(path)
        @code_of ||= {}
        @code_of[path] ||= @source.read(path).to_s.each_line.reject { |l| l =~ COMMENT_LINE }.join
      end

      # A name on its own is not proof: `.read` or `escape:` is everywhere. The file must also name the library's
      # class (Ruby), or import the package (JavaScript, unless a page loads the library as a global).
      def names_library?(path, sym, finding, ruby, symbols)
        @names_library ||= {}
        if ruby
          return true if sym.include?("::") && !sym.include?("#")
          return true if sym !~ /::|\.|#/ && finding.affects.any? { |a| RAILS_PARTS.include?(a[:package]) }

          # A common method (`Zip::File#read`): the file must name that very class. A distinctive one
          # (`Entry#get_input_stream`): naming the library is enough.
          receiver, meth = sym.split("#")
          distinctive = meth.nil? || distinctive?(meth)
          # `Sanitize#node!`: a gem's main class has no `::`, and few methods end in `!`.
          own_class = meth.to_s.end_with?("!") && finding.affects.any? { |a| squash(a[:package]) == squash(receiver) }
          return false if !distinctive && !receiver.include?("::") && !own_class

          roots = if !distinctive then [receiver]
                  elsif sym =~ /\A[A-Z]/ && sym.include?("::") then [sym.split("::").first]
                  else # rubyzip's code is under `Zip`, as the advisory's other names say
                    (finding.affects.map { |a| a[:package].split(/[-_]/).map(&:capitalize).join } + symbols.grep(/\A[A-Z]\w*::/).map { |s| s.split("::").first }).uniq
                  end
          key = [path, roots]
          return @names_library[key] if @names_library.key?(key)

          text = code_of(path)
          # `config/puma.rb` is Puma's own file, though nothing in it says so.
          @names_library[key] = roots.any? { |r| text =~ /\b#{Regexp.escape(r)}\b/i || File.basename(path, ".rb").downcase == r.downcase }
        else
          return true unless finding.affects.all? { |a| a[:origin] == :lockfile }

          key = [path, finding.affects.map { |a| a[:package] }.uniq]
          return @names_library[key] if @names_library.key?(key)

          text = code_of(path)
          @names_library[key] = key.last.any? { |n| text =~ %r{(from\s+|require\(\s*|import\s*\(?\s*)['"]#{Regexp.escape(n)}(/[^'"]*)?['"]} }
        end
      end

      # hits: [path, line, text, symbol] for each place the app's own code uses a name from the advisory.
      def named_verdict(base, symbols, hits, finding = nil)
        names = symbols.map { |x| "`#{x}`" }.join(", ")
        if hits.any?
          used = hits.map(&:last).uniq.map { |x| "`#{x}`" }.join(", ")
          { verdict: "Yes", reason: "The advisory names #{names}; the app's own code uses #{used}. #{base[:reason]}".strip,
            evidence: hits.map { |path, line, text, _| [path, line, text] }.first(5), named: symbols }
        elsif finding && finding.affects.any? { |a| a[:ecosystem] == "RubyGems" && EVERY_REQUEST.include?(a[:package]) }
          base.merge(verdict: "Likely", named: symbols,
                     reason: "#{base[:reason]} The app's own code does not name #{names}, but this gem works on every request, so that does not make it safe.".strip)
        elsif base[:verdict] == "Yes"
          { verdict: "Likely", reason: "The app loads the package, but its own code does not call #{names}, the part the advisory names. #{base[:reason]}".strip,
            evidence: base[:evidence], named: symbols }
        else
          base.merge(reason: "#{base[:reason]} The app's own code does not call #{names}, the part the advisory names.".strip, named: symbols)
        end
      end

      # A file the vendored-JS scan recognised as a library, or named like one (jquery.foo.js, bootstrap.js).
      def library_copy?(path)
        @library_files ||= @manifests.select { |m| m.kind == :vendored_js }.flat_map(&:packages).flat_map do |p|
          p.note.to_s.sub(/\Afound in /, "").sub(/ \(and more\)\z/, "").split(", ")
        end.map { |x| [x, true] }.to_h
        return true if @library_files[path]

        base = File.basename(path)
        VendoredJs::LIBRARIES.any? { |name, hint, _| base =~ hint && base.downcase.start_with?(name.sub(%r{\A@[^/]+/}, "").split(".").first.to_s[0, 5]) }
      end

      def assess_one(affect)
        case affect[:origin]
        when :vendored_js then vendored_js(affect)
        when :bundled_js then bundled_js(affect)
        when :github_action
          reason = "Runs in CI (#{affect[:lockfile]}), not in the app. A vulnerable action can leak the workflow's secrets and tokens, so check whether the advisory's part is used."
          commits = affect[:note].to_s.scan(/@(\h{12})\h{28,}/).flatten.uniq
          reason += " #{affect[:version]} is what the comment beside commit #{commits.join(', ')} says; the commit itself was not looked up, so check that first." if commits.any?
          { verdict: "Needs review", reason: reason, evidence: [] }
        when :importmap then importmap(affect)
        when :cdn then cdn(affect)
        when :asset_gem then asset_gem(affect)
        when :vendored_gem then { verdict: "Likely", reason: "A gem copied into the project (#{affect[:lockfile]}).", evidence: [] }
        when :rails2_config then rails2_config(affect)
        else
          case affect[:ecosystem]
          when "RubyGems" then gem(affect)
          when "npm" then npm(affect)
          when "PyPI" then python(affect)
          else { verdict: "Needs review", reason: "", evidence: [] }
          end
        end
      end

      def gem(a)
        name = a[:package]
        dir = File.dirname(a[:lockfile])
        groups = @groups.fetch(a[:lockfile], {})
        g = groups[name]
        if a[:dev] == true
          if g && g[:groups].include?(:assets)
            return { verdict: "Unlikely", why: :environment, reason: "Only in the Gemfile's assets group, which Rails 3.1/3.2 loads to build assets, not when the app runs.", evidence: [] }
          end
          return { verdict: "Unlikely", why: :environment, reason: "Only in the development/test groups#{via(a)}.", evidence: [] }
        end
        if dir =~ TOOLING_DIR
          return { verdict: "Unlikely", why: :tooling, reason: "Only in #{a[:lockfile]}, a Gemfile for a script or tooling, not the running app.", evidence: [] }
        end

        if a[:direct]
          if g && g[:require_false]
            hits = grep_ruby_require(name, dir)
            return hits.empty? ? { verdict: "Likely", reason: "In the Gemfile with require: false; no require of it found in the app's code.", evidence: [] }
                               : { verdict: "Yes", reason: "In the Gemfile and required by the app's code.", evidence: hits }
          end
          if bundler_require?(dir)
            return { verdict: "Yes", reason: "In the Gemfile's runtime groups, so Bundler.require loads it when the app boots.",
                     evidence: grep_ruby_require(name, dir).first(3) }
          end

          hits = grep_ruby_require(name, dir)
          return hits.empty? ? { verdict: "Likely", reason: "A direct runtime dependency; no require of it found.", evidence: [] }
                             : { verdict: "Yes", reason: "Required by the app's code.", evidence: hits }
        end
        roots = roots_of(a[:lockfile], name)
        runtime_roots = roots.reject { |r| (groups.dig(r, :groups) || [:default]).all? { |x| Lockfiles::NON_RUNTIME_GROUPS.include?(x) } }
        if runtime_roots.any?
          { verdict: "Likely", reason: "Ships inside #{list(runtime_roots)}, which the app uses; the app does not load it directly.", evidence: [] }
        elsif roots.any?
          { verdict: "Unlikely", why: :environment, reason: "Only pulled in by development/test gems: #{list(roots)}.", evidence: [] }
        else
          { verdict: "Likely", reason: "A runtime dependency#{via(a)}.", evidence: [] }
        end
      end

      def npm(a)
        name = a[:package]
        dir = File.dirname(a[:lockfile])
        return { verdict: "Unlikely", why: :environment, reason: "Only a development dependency (build, test or lint tooling)#{via(a)}.", evidence: [] } if a[:dev] == true
        if dir =~ TOOLING_DIR
          return { verdict: "Unlikely", why: :tooling, reason: "Only used by the script or tooling in #{dir}, which is not part of the running app.", evidence: [] }
        end
        if a[:direct] && name =~ BUILD_TOOL
          return { verdict: "Unlikely", why: :environment, reason: "#{name} is a build, lint or test tool: it runs when assets are built and does not ship.", evidence: [] }
        end

        if a[:direct]
          hits = grep_js_import(name, dir)
          return { verdict: "Yes", reason: "Imported by the app's JavaScript (#{dir == '.' ? 'project root' : dir}).", evidence: hits } unless hits.empty?

          return { verdict: "Likely", reason: "A declared dependency in #{File.join(dir, 'package.json').sub(%r{\A\./}, '')}; no direct import found (it may be used by the build or loaded globally).", evidence: [] }
        end
        roots = roots_of(a[:lockfile], name)
        dev_roots = roots.select { |r| Array((@by_lockfile[a[:lockfile]] || {})[r]).any? { |p| p.direct && p.dev == true } }
        if roots.any? && a[:dev].nil? && dev_roots == roots
          { verdict: "Unlikely", why: :environment, reason: "Only development dependencies pull it in (#{list(roots)}).", evidence: [] }
        elsif roots.any? && roots.all? { |r| r =~ BUILD_TOOL || dev_roots.include?(r) }
          { verdict: "Unlikely", why: :environment, reason: "Only build, lint or test tools pull it in (#{list(roots)}): it runs when assets are built and does not ship.", evidence: [] }
        elsif roots.any?
          shipped = roots.reject { |r| r =~ BUILD_TOOL || dev_roots.include?(r) }
          { verdict: "Likely", reason: "Ships inside #{list(shipped)}#{a[:dev].nil? ? '' : ' (a production dependency)'}.", evidence: [] }
        else
          { verdict: "Likely", reason: "A production dependency#{via(a)}.", evidence: [] }
        end
      end

      def python(a)
        hits = python_imports(a).first(5)
        return { verdict: "Unlikely", why: :environment, reason: "Only in a development/test requirements file.", evidence: [] } if a[:dev] == true
        if File.dirname(a[:lockfile]) =~ TOOLING_DIR
          return { verdict: "Unlikely", why: :tooling, reason: "Only used by the script or tooling in #{File.dirname(a[:lockfile])}, which is not part of the running app.", evidence: [] }
        end
        return { verdict: "Yes", reason: "Imported by the project's Python code.", evidence: hits } unless hits.empty?

        { verdict: "Needs review", reason: "Installed for the Python code in #{File.dirname(a[:lockfile])}; not imported directly (it may come in underneath another package).", evidence: [] }
      end

      # Lines that import the package: `import yaml`, `import os, yaml as y`, `from yaml import x`, and for a
      # module inside a shared namespace `from google.cloud import storage`.
      def python_imports(a)
        @python_imports ||= {}
        @python_imports[[a[:package], File.dirname(a[:lockfile])]] ||= begin
          forms = PythonModules.for(a[:package], @source.root).map do |mod|
            m = Regexp.escape(mod)
            parent, _, child = mod.rpartition(".")
            inside = parent.empty? ? "" : "|from\\s+#{Regexp.escape(parent)}\\s+import\\s+([^#]*[ ,(])?#{Regexp.escape(child)}([ ,;)]|$)"
            "from\\s+#{m}(\\.|\\s)|import\\s+([^#]*[ ,])?#{m}([., ;]|$)#{inside}"
          end
          @source.grep("^\\s*(#{forms.join('|')})", dirs: [File.dirname(a[:lockfile])], globs: ["*.py"], limit: nil)
        end
      end

      # The advisory's names in Python code. Only files that import the package count, so another library's
      # `load` or `Session` does not: `yaml.load(`, `y.load(` after `import yaml as y`, `from yaml import load`,
      # or the last part alone when it is distinctive (`SandboxedEnvironment`, `full_load`).
      def python_code_check(finding, base, symbols)
        imports = finding.affects.flat_map { |a| python_imports(a) }.uniq
        aliases = imports.flat_map { |_, _, t| t.scan(/([\w.]+)\s+as\s+(\w+)/) }
        files = imports.map { |i| [i.first, true] }.to_h
        dirs = finding.affects.map { |a| File.dirname(a[:lockfile].to_s) }.uniq
        wanted = symbols.map { |s| [s, python_pattern(s.tr("#", "."), aliases), s.split(/\.|#/).last] }
        needles = wanted.map(&:last).uniq.sort
        hits = files.empty? ? [] : wanted.flat_map do |sym, pattern, needle|
          @source.grep_within(needles, pattern, dirs: dirs, globs: ["*.py"], limit: nil, exclude: SKIP_FOR_NAMED, needle: needle)
                 .select { |path, _, text| files[path] && path !~ LIBRARY_FILE && path !~ TOOLING_DIR && text !~ COMMENT_LINE }
                 .first(3).map { |h| h + [sym] }
        end
        named_verdict(base, symbols, hits)
      end

      def python_pattern(symbol, aliases)
        *before, last = symbol.split(".")
        word = Regexp.escape(last)
        return "\\b#{word}\\b" if before.empty? || last =~ /\A[A-Z]\w{7,}\z/ || (last.length >= 8 && last.include?("_"))

        owner = before.last
        owners = [owner] + aliases.select { |name, _| name.split(".").last == owner }.map(&:last)
        "\\b(#{owners.uniq.map { |o| Regexp.escape(o) }.join('|')})\\.#{word}\\b|^\\s*from\\s+\\S+\\s+import\\s.*\\b#{word}\\b"
      end

      # A copied library matters only if a page loads it: look for its file name in layouts, views,
      # helpers, asset lists and other JS (bundles are referenced by name without their build number).
      def vendored_js(a)
        files = note_files(a)
        what = "#{a[:package]} #{a[:version]}"
        loaded, unused, refs = split_by_use(files)
        if refs.empty?
          { verdict: "Unlikely", why: :unused, reason: "A copy of #{what} sits in the project (#{files.first(2).join(', ')}), but no layout, view, asset list or script refers to it, so no page appears to load it. Delete it if it is unused.", evidence: [] }
        elsif server_side?(loaded, refs)
          { verdict: "Likely", reason: "A copy of #{what} (#{loaded.first(2).join(', ')}) is used by #{ref_list(refs)}, outside the folders the web app serves, so it appears to run on the server (a script or tool) rather than in users' browsers.#{unused_note(unused)}", evidence: refs }
        else
          { verdict: "Likely", reason: "A copy of #{what} is loaded by the app: #{ref_list(refs)} refers to #{loaded.first(2).join(', ')}, so it ships to browsers.#{unused_note(unused)}", evidence: refs }
        end
      end

      # A library compiled into a built bundle (found by its banner inside the bundle or its source map).
      def bundled_js(a)
        files = note_files(a)
        what = "#{a[:package]} #{a[:version]}"
        loaded, unused, refs = split_by_use(files)
        if refs.empty?
          { verdict: "Needs review", reason: "#{what} is compiled into #{files.first(2).join(', ')}. No view or script names that file, so check whether the build's own loader serves it or whether it is unused.", evidence: [] }
        elsif server_side?(loaded, refs)
          { verdict: "Likely", reason: "#{what} is compiled into #{loaded.first(2).join(', ')}, which #{ref_list(refs)} uses outside the folders the web app serves, so it appears to run on the server rather than in users' browsers.#{unused_note(unused)}", evidence: refs }
        else
          { verdict: "Likely", reason: "#{what} is compiled into #{loaded.first(2).join(', ')}, which #{ref_list(refs)} loads, so it ships to browsers.#{unused_note(unused)}", evidence: refs }
        end
      end

      def note_files(a)
        a[:note].to_s.sub(/\Afound in /, "").sub(/ \(and more\)\z/, "").split(", ")
      end

      # The files something refers to (named first in the reason), the ones nothing refers to, and the references.
      def split_by_use(files)
        by_file = files.map { |f| [f, (file_references(f) + include_references(f)).uniq] }
        loaded = by_file.reject { |_, r| r.empty? }.map(&:first)
        [loaded, files - loaded, by_file.flat_map(&:last).uniq.first(4)]
      end

      def ref_list(refs)
        refs.map { |p, l, _| "#{p}:#{l}" }.first(2).join(", ")
      end

      def unused_note(unused)
        return "" if unused.empty?

        n = unused.size
        " #{n == 1 ? 'An unused copy' : "#{n} unused copies"} (#{unused.first(2).join(', ')}) also contain#{n == 1 ? 's' : ''} it."
      end

      # Folders a web app serves to browsers or renders pages from, and files that list or load browser assets.
      SERVED = %r{(\A|/)(public|app/(assets|javascript|frontend|views|helpers|components)|vendor/assets|lib/assets|client|frontend|static|web)/|(\A|/)config/[^/]+\.(ya?ml|json)\z|\.(erb|haml|slim|html?)\z}.freeze
      # Folders a Ruby app keeps server-side code in (not lib/assets, which the asset pipeline serves).
      SERVER_DIR = %r{\A(?:(.*?)/)?(lib|script|scripts|bin)/(?!assets/)}.freeze

      # True when the copies and everything that uses them sit outside what the web app serves
      # (for example a server-side PDF or chart renderer under lib/), so the code does not reach browsers.
      def server_side?(loaded, refs)
        return false if loaded.empty? || loaded.any? { |f| f =~ SERVED } || refs.any? { |p, _, _| p =~ SERVED }

        loaded.all? do |f|
          m = SERVER_DIR.match(f)
          m && (@source.files.include?(m[1] ? "#{m[1]}/Gemfile" : "Gemfile") || @source.files.include?(m[1] ? "#{m[1]}/config/application.rb" : "config/application.rb"))
        end
      end

      # Rails 2.x without Bundler: RAILS_GEM_VERSION and config.gem in config/environment.rb load at boot.
      def rails2_config(a)
        note = a[:note].to_s
        if note.start_with?("RAILS_GEM_VERSION")
          { verdict: "Yes", reason: "The app runs on Rails #{a[:version]}: #{note} loads #{a[:package]} when it boots.", evidence: [] }
        elsif note.include?(":lib => false")
          { verdict: "Likely", reason: "Declared with config.gem and :lib => false (#{a[:lockfile]}): installed for the app but not loaded at boot.", evidence: [] }
        else
          { verdict: "Yes", reason: "Declared with config.gem in #{a[:lockfile]}, which Rails 2 loads when the app boots.", evidence: [] }
        end
      end

      def importmap(a)
        hits = grep_js_import(a[:package], ".")
        return { verdict: "Yes", reason: "Pinned in the import map and imported by the app's JavaScript, so browsers load it.", evidence: hits } unless hits.empty?

        { verdict: "Likely", reason: "Pinned in the import map (#{a[:lockfile]}); no import of it found, but a pin is served to browsers and may be preloaded.", evidence: [] }
      end

      def cdn(a)
        places = a[:note].to_s.sub(/\Aloaded from a CDN in /, "").split(", ")
        pages = places.select { |p| p =~ %r{(\A|/)app/(views|helpers|javascript|assets/javascripts|assets/stylesheets|frontend|components)/|\A public/[^/]+\.html|\.html?:}x && p !~ %r{(\A|/)vendor/} }
        ev = places.first(3).map { |p| f, l = p.split(":"); [f, l.to_i, "loads #{a[:package]} #{a[:version]} from a CDN"] }
        if pages.any?
          { verdict: "Yes", reason: "The app loads #{a[:package]} #{a[:version]} straight from a CDN (#{pages.first(2).join(', ')}).", evidence: ev }
        else
          { verdict: "Likely", reason: "Loaded from a CDN in #{places.first(2).join(', ')}.", evidence: ev }
        end
      end

      # Asset-gem libraries reach pages through Sprockets/Propshaft: `//= require jquery3`, `*= require bootstrap`,
      # `@import "bootstrap"`, or javascript_include_tag / stylesheet_link_tag.
      def asset_gem(a)
        return { verdict: "Unlikely", why: :environment, reason: "Ships inside #{Array(a[:parents]).first}, which is only in the development/test groups.", evidence: [] } if a[:dev] == true

        names = [a[:package].sub(%r{\A@[^/]+/}, ""), Array(a[:parents]).first.to_s.sub(/-(rails|sass|source)\z/, "")].uniq.reject(&:empty?)
        alt = names.map { |n| Regexp.escape(n) }.join("|")
        re = "(require(_tree)?[[:space:]]+['\"]?(#{alt})[0-9a-z_./-]*|@import[[:space:]]+['\"]?~?(#{alt})|@use[[:space:]]+['\"]?(#{alt})|(javascript_include_tag|stylesheet_link_tag)[[:space:](]+['\"](#{alt}))"
        hits = @source.grep(re, dirs: ["."], globs: %w[*.js *.coffee *.css *.scss *.sass *.erb *.haml *.slim], limit: 20)
                      .reject { |p, _, _| p =~ %r{(\A|/)(node_modules|spec|test|vendor/bundle)/} }.first(4)
        if hits.any?
          { verdict: "Yes", reason: "Ships inside the #{Array(a[:parents]).first} gem, and the app's asset files load it.", evidence: hits }
        else
          { verdict: "Likely", reason: "Ships inside the #{Array(a[:parents]).first} gem; no require or @import of it found in the app's assets.", evidence: [] }
        end
      end

      REF_GLOBS = %w[*.erb *.haml *.slim *.html *.rb *.yml *.yaml *.js *.jsx *.ts *.tsx *.json *.css *.scss].freeze

      # Lines outside the file itself that mention its name (minus .js/.min and a numeric build suffix, with or
      # without "_"). A view may write the build number as ERB or Ruby interpolation: grid<%= VERSION %>-min.js.
      def file_references(path)
        key = File.basename(path).sub(/\.js\z/, "").sub(/[.-]min\z/, "").sub(/_?\d{5,}\z/, "")
        return [] if key.length < 4 || %w[index main app jquery bundle].include?(key.downcase)

        @ref_cache ||= {}
        dir = File.dirname(path)
        parent = File.basename(dir)
        # One search for every line that names a .js file, shared by all the copies; each name is matched in Ruby.
        @ref_cache[path] ||= @source.grep_within("\\.js", "(^|[/'\"= ])#{Regexp.escape(key)}([._-]min)?(_[0-9\#{}A-Za-z_]*|_?(<%=?[^%]*%>|\#\\{[^}]*\\}|[0-9]{5,}))?([.-]min)?\\.js", dirs: ["."], globs: REF_GLOBS, limit: 200, needle: key)
                                    .reject { |p, _, t| p == path || t =~ %r{\A\s*(#|//|\*|<!--|/\*)} || p =~ %r{(\A|/)(node_modules|spec|test|\.claude|docs?)/|\.map\z} }
                                    .select { |p, _, t| t.include?("#{parent}/") || File.dirname(p) == dir }
                                    .first(4)
      end

      RAILS_DEFAULT_JS = %w[prototype effects dragdrop controls].freeze

      # Loads by name without ".js", as Rails helpers and Sprockets write them: javascript_include_tag "prototype"
      # (Rails 1-3.0, public/javascripts), `//= require jquery.ui.all` (Sprockets, Rails 3.1+), and
      # javascript_include_tag :defaults / :all, which load public/javascripts' Prototype files or every file there.
      def include_references(path)
        key = File.basename(path).sub(/\.js\z/, "")
        return [] if key.length < 3

        @include_cache ||= {}
        @include_cache[path] ||= begin
          k = Regexp.escape(key)
          hits = @source.grep_within("javascript_include_tag|=\\s*require", "(javascript_include_tag|=\\s*require).*['\" /(]#{k}(\\.js)?(['\" ,)]|$)", dirs: ["."], globs: REF_GLOBS, limit: 50, needle: key)
                        .reject { |p, _, _| p == path || p =~ %r{(\A|/)(node_modules|spec|test|\.claude|docs?)/} }
          if path =~ %r{(\A|/)public/javascripts/[^/]+\z}
            kind = RAILS_DEFAULT_JS.include?(key) ? "(defaults|all)" : "all"
            hits += @source.grep("javascript_include_tag\\s*\\(?\\s*:#{kind}", dirs: ["."], globs: REF_GLOBS, limit: 5)
          end
          hits.uniq.first(4)
        end
      end

      def runtime(f)
        if f.affects.any? { |a| a[:origin] == :service }
          return { verdict: "Needs review", reason: "A Dockerfile or compose file in the project runs this version. Exposed if production runs " \
                   "these images; not if they only describe local development and production uses another version or a managed service.",
                   evidence: [] }
        end
        replaced = ruby_library_replaced(f)
        return replaced if replaced

        { verdict: "Likely", reason: "The app runs on this version. Whether it is really exposed depends on whether it uses the affected feature: read the advisory.", evidence: [] }
      end

      # A flaw in a library that comes with Ruby and is a gem too (rexml, uri, erb): with a fixed version in Gemfile.lock,
      # Bundler loads that one instead of Ruby's copy. Every Gemfile.lock of the app must have it, in a group that ships.
      def ruby_library_replaced(f)
        return nil unless f.affects.all? { |a| a[:package] == "Ruby" }

        locks = @manifests.select { |m| m.kind == :gemfile_lock && File.dirname(m.path) !~ TOOLING_DIR }
        return nil if locks.empty?

        AdvisoryDb.gems_for(f.all_ids).each do |adv|
          used = locks.map { |m| m.packages.find { |p| p.name == adv[:gem] && !p.dev } }
          next unless used.all? { |p| p && fixed_version?(p.version, adv) }

          return { verdict: "Unlikely", why: :unused, evidence: [],
                   reason: "The flaw is in #{adv[:gem]}, which comes with Ruby and is a gem too. The app loads #{adv[:gem]} " \
                           "#{used.map(&:version).uniq.join(' and ')} from #{locks.map(&:path).first(3).join(', ')}, which does not have it. " \
                           "Only scripts run without Bundler use Ruby's own copy." }
        end
        nil
      end

      def fixed_version?(version, adv)
        v = Version.parse(version)
        v && (adv[:patched] + adv[:unaffected]).any? { |req| RuntimeAdvisories.satisfied?(req, v) } ? true : false
      end

      # Rails loads every gem in the default group at boot when config/application.rb calls Bundler.require.
      def bundler_require?(dir)
        @bundler_require ||= {}
        return @bundler_require[dir] if @bundler_require.key?(dir)

        app = dir == "." ? "config/application.rb" : File.join(dir, "config/application.rb")
        @bundler_require[dir] = (@source.read(app).to_s =~ /^\s*Bundler\.require/) ? true : (dir == "." && @rails_bundler_require)
      end

      def grep_ruby_require(name, dir)
        dirs = CODE_DIRS_RUBY.map { |d| dir == "." ? d : File.join(dir, d) } + [dir == "." ? "config.ru" : File.join(dir, "config.ru")]
        names = [name, name.tr("-", "/"), REQUIRE_AS[name]].compact.uniq.map { |n| Regexp.escape(n) }.join("|")
        @source.grep("require\\s*\\(?\\s*['\"](#{names})(/[^'\"]*)?['\"]", dirs: dirs, globs: ["*.rb", "*.ru", "*.rake"], limit: 5)
      end

      def grep_js_import(name, dir)
        n = Regexp.escape(name)
        re = "(from\\s+['\"]#{n}(/[^'\"]*)?['\"]|require\\(\\s*['\"]#{n}(/[^'\"]*)?['\"]\\s*\\)|import\\s*\\(?\\s*['\"]#{n}(/[^'\"]*)?['\"])"
        @source.grep(re, dirs: [dir], globs: SOURCE_GLOBS_JS, limit: 5)
      end

      # The packages the project declares itself that (directly or through others) pull this one in.
      def roots_of(lockfile, name)
        index = @by_lockfile[lockfile] || {}
        seen = {}
        roots = []
        queue = [name]
        until queue.empty? || seen.size > 2000
          n = queue.shift
          next if seen[n]

          seen[n] = true
          Array(index[n]).each do |p|
            roots << p.name if p.direct && p.name != name
            queue.concat(Array(p.parents))
          end
        end
        roots.uniq
      end

      def via(a)
        p = Array((@by_lockfile[a[:lockfile]] || {})[a[:package]]).flat_map { |x| Array(x.parents) }.uniq
        p.empty? ? "" : " (via #{list(p)})"
      end

      def list(names)
        names.size > 3 ? "#{names.first(3).join(', ')} and #{names.size - 3} more" : names.join(", ")
      end
  end
end
