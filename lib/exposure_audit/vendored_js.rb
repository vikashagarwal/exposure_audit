# frozen_string_literal: true

require "json"

module ExposureAudit
  # JavaScript libraries copied into the project rather than installed by a package manager
  # (public/, vendor/assets, app/assets, lib/, ...). Found by the version banner a library prints in
  # the comment at the top of its own file, then checked against OSV.dev under its npm name.
  # Only files whose name looks like a library are read, and only their first 20 KB.
  module VendoredJs
    C = '^\s*(?:/\*!?|\*|//!?)\s*' # a banner starts a comment line
    # [npm package name, file-name hint, banner regex with the version as group 1]
    LIBRARIES = [
      ["jquery",               /jquery/i,     /#{C}jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/],
      ["jquery-ui",            /jquery.?ui/i, /#{C}jQuery UI - v(\d+\.\d+\.\d+)/],
      ["jquery-migrate",       /migrate/i,    /#{C}jQuery Migrate - v(\d+\.\d+\.\d+)/],
      ["jquery-validation",    /validat/i,    /#{C}jQuery Validation Plugin -? ?v(\d+\.\d+\.\d+)/],
      ["bootstrap",            /bootstrap/i,  /#{C}Bootstrap v(\d+\.\d+\.\d+)/],
      ["bootstrap-datepicker", /datepicker/i, /#{C}Datepicker for Bootstrap v(\d+\.\d+\.\d+)/],
      # moment and moment-timezone print the same "version :" line under their own name
      ["moment",               /moment/i,     %r{^\s*//!?\s*moment\.js\s*\n\s*//!?\s*version : (\d+\.\d+\.\d+)}],
      ["moment-timezone",      /moment/i,     %r{^\s*//!?\s*moment-timezone\.js\s*\n\s*//!?\s*version : (\d+\.\d+\.\d+)}],
      ["lodash",               /lodash/i,     /#{C}(?:@license )?(?:Lodash|lodash) (?:lodash\.com\/license \| )?v?(\d+\.\d+\.\d+)|var VERSION = '(\d+\.\d+\.\d+)'/],
      ["underscore",           /underscore/i, /#{C}Underscore\.js (\d+\.\d+\.\d+)/],
      ["backbone",             /backbone/i,   /#{C}Backbone\.js (\d+\.\d+\.\d+)/],
      ["handlebars",           /handlebars/i, /#{C}handlebars v(\d+\.\d+\.\d+)/i],
      ["angular",              /angular/i,    /#{C}(?:@license )?AngularJS v(\d+\.\d+\.\d+)/],
      ["vue",                  /vue/i,        /#{C}Vue\.js v(\d+\.\d+\.\d+)/],
      ["react",                /react/i,      /#{C}React(?:DOM)? v(\d+\.\d+\.\d+)/],
      ["knockout",             /knockout/i,   /#{C}Knockout JavaScript library v(\d+\.\d+\.\d+)/],
      ["dompurify",            /purify/i,     /#{C}@license DOMPurify (\d+\.\d+\.\d+)/],
      ["ckeditor4",            /ckeditor/i,   /CKEDITOR=\{timestamp:"[^"]*",version:"(4\.\d+\.\d+)/],
      ["tinymce",              /tinymce/i,    /#{C}TinyMCE version (\d+\.\d+\.\d+)/],
      ["summernote",           /summernote/i, /#{C}Summernote v(\d+\.\d+\.\d+)/],
      ["froala-editor",        /froala/i,     /#{C}froala_editor v(\d+\.\d+\.\d+)/],
      ["d3",                   /(^|[^a-z])d3/i, /#{C}https:\/\/d3js\.org v(\d+\.\d+\.\d+)/],
      ["chart.js",             /chart/i,      /#{C}Chart\.js v(\d+\.\d+\.\d+)/],
      ["highcharts",           /highchart/i,  /#{C}Highcharts (?:JS )?v(\d+\.\d+\.\d+)/],
      ["select2",              /select2/i,    /#{C}Select2 (\d+\.\d+\.\d+)/],
      ["datatables.net",       /datatables/i, /#{C}DataTables (\d+\.\d+\.\d+)/],
      ["fullcalendar",         /fullcalendar/i, /#{C}FullCalendar v(\d+\.\d+\.\d+)/],
      ["pdfjs-dist",           /pdf/i,        /pdfjsVersion = ['"](\d+\.\d+\.\d+)/],
      ["video.js",             /video/i,      /#{C}Video\.js (\d+\.\d+\.\d+)/],
      ["plupload",             /plupload/i,   /#{C}Plupload - multi-runtime File Uploader\s+v?(\d+\.\d+\.\d+)/],
      ["marked",               /marked/i,     /#{C}marked v(\d+\.\d+\.\d+)/],
      ["socket.io-client",     /socket/i,     /#{C}Socket\.IO v(\d+\.\d+\.\d+)/],
      ["@fancyapps/fancybox",  /fancybox/i,   /#{C}fancyBox v(\d+\.\d+\.\d+)/i],
      ["sweetalert2",          /sweetalert/i, /#{C}sweetalert2 v(\d+\.\d+\.\d+)/],
      ["axios",                /axios/i,      /#{C}axios v(\d+\.\d+\.\d+)/],
      ["swiper",               /swiper/i,     /#{C}Swiper (\d+\.\d+\.\d+)/],
      ["clipboard",            /clipboard/i,  /#{C}clipboard\.js v(\d+\.\d+\.\d+)/],
      ["sortablejs",           /sortable/i,   /#{C}Sortable (\d+\.\d+\.\d+)/],
      ["quill",                /quill/i,      /#{C}Quill Editor v(\d+\.\d+\.\d+)/],
      ["@popperjs/core",       /popper/i,     %r{#{C}@popperjs/core v(\d+\.\d+\.\d+)}],
      ["flatpickr",            /flatpickr/i,  /#{C}flatpickr v(\d+\.\d+\.\d+)/],
      ["jszip",                /zip/i,        /^\s*JSZip v(\d+\.\d+\.\d+) - A JavaScript class/],
      ["ua-parser-js",         /ua.?parser/i, /#{C}UAParser\.js v(\d+\.\d+\.\d+)/],
      ["leaflet",              /leaflet/i,    /#{C}Leaflet (\d+\.\d+\.\d+), a JS library/],
      ["highlight.js",         /highlight/i,  /^\s*(?:\/\*!?\s*|\*\s*)?[Hh]ighlight\.js v(\d+\.\d+\.\d+)/],
      ["markdown-it",          /markdown/i,   /#{C}markdown-it (\d+\.\d+\.\d+)/],
      ["showdown",             /showdown/i,   %r{/\*! showdown v ?(\d+\.\d+\.\d+)}],
      ["jspdf",                /pdf/i,        /jsPDF - PDF Document creation from JavaScript\s*\n\s*\*?\s*Version (\d+\.\d+\.\d+)/],
      ["bootstrap-select",     /select/i,     /#{C}Bootstrap-select v(\d+\.\d+\.\d+)/],
      ["blueimp-file-upload",  /upload/i,     /#{C}jQuery File Upload Plugin (\d+\.\d+\.\d+)/],
      ["jquery-mobile",        /mobile/i,     /#{C}jQuery Mobile v?(\d+\.\d+\.\d+)/],
      # Rails 1.x-3.0 defaults in public/javascripts (Prototype 1.7 and 1.6.0.3 have two- and four-part versions)
      ["prototype",            /prototype/i,  /#{C}Prototype JavaScript framework, version (\d+\.\d+(?:\.\d+){0,2})/],
      ["scriptaculous",        /effects|dragdrop|controls|scriptaculous|slider|builder|sound/i, /#{C}script\.aculo\.us \S+ v(\d+\.\d+\.\d+)/]
    ].freeze

    # Libraries OSV.dev has no npm package entry for: listed under ecosystem "JavaScript" (never sent to OSV),
    # and checked against NVD when a CPE is known.
    NOT_IN_OSV = { "prototype" => "cpe:2.3:a:prototypejs:prototype", "scriptaculous" => nil }.freeze
    # Libraries with no releases any more: no fix will come, so the report says so.
    UNMAINTAINED = { "prototype" => "1.7.3 (2015)", "scriptaculous" => "1.9.0 (2010)" }.freeze

    module_function

    # The version a file's banner gives for one library (by npm name), or nil.
    def version_in(text, npm_name)
      LIBRARIES.each do |name, _hint, re|
        next unless name == npm_name

        m = text.match(re) or next
        return m.captures.compact.first
      end
      nil
    end

    # Bundles and concatenated files are read whole up to this size, for the banners kept inside them.
    BUNDLE_BYTES = 30_000_000
    # A source map is read up to this size.
    MAP_BYTES = 60_000_000
    # A license comment (/*! ... */, /* ... */) or a run of //! lines, where libraries keep their banner.
    COMMENT = %r{/\*.{0,600}?\*/|(?://![^\n]*\n){1,4}}m.freeze

    # Packages for every library version found, each listing up to 5 files it was found in.
    def find(source, config)
      candidates = source.files.select do |f|
        f.end_with?(".js") && !config.excluded?(f) && LIBRARIES.any? { |_, hint, _| File.basename(f) =~ hint }
      end
      found = {}
      source.heads(candidates).each do |path, text|
        next unless text

        base = File.basename(path)
        LIBRARIES.each do |name, hint, re|
          next unless base =~ hint
          m = text.match(re) or next

          version = m.captures.compact.first
          ecosystem = NOT_IN_OSV.key?(name) ? "JavaScript" : "npm"
          entry = found["#{name}|#{version}"] ||= Package.new(name: name, version: version, ecosystem: ecosystem, lockfile: path,
                                                               direct: true, dev: nil, parents: [], origin: :vendored_js, note: [])
          entry.note << path unless entry.note.size >= 5
        end
      end
      finish(found.values)
    end

    # Libraries compiled into built bundles or concatenated files: their banners past the first 20 KB, or in
    # a file not named after them, and the library sources inside source maps (`*.js.map` sourcesContent).
    # `known` are the packages find returned, so a file's own library is not listed twice.
    def find_in_bundles(source, config, known = [])
      seen = {}
      known.each { |p| p.note.to_s.sub(/\Afound in /, "").sub(/ \(and more\)\z/, "").split(", ").each { |f| seen["#{f}|#{p.name}|#{p.version}"] = true } }
      found = {}
      add = lambda do |name, version, path|
        next if seen["#{path}|#{name}|#{version}"]

        entry = found["#{name}|#{version}"] ||= Package.new(name: name, version: version, ecosystem: NOT_IN_OSV.key?(name) ? "JavaScript" : "npm",
                                                            lockfile: path, direct: true, dev: nil, parents: [], origin: :bundled_js, note: [])
        entry.note << path unless entry.note.size >= 5 || entry.note.include?(path)
      end

      js = source.files.select { |f| f.end_with?(".js") && !config.excluded?(f) }
      source.heads(js, BUNDLE_BYTES).each do |path, text|
        next unless text && text.size > 20_000

        text.scan(COMMENT) do |block|
          next unless block =~ /\d+\.\d+\.\d+/

          LIBRARIES.each do |name, _hint, re|
            m = block.match(re) or next
            add.call(name, m.captures.compact.first, path)
          end
        end
      end

      files = source.files
      maps = files.select { |f| f.end_with?(".js.map") && !config.excluded?(f) }
      by_name = LIBRARIES.group_by(&:first)
      source.heads(maps, MAP_BYTES).each do |path, text|
        data = begin
          JSON.parse(text.to_s)
        rescue JSON::ParserError
          next
        end
        next unless data.is_a?(Hash)

        bundle = path.sub(/\.map\z/, "")
        bundle = path unless files.include?(bundle)
        contents = Array(data["sourcesContent"])
        Array(data["sources"]).each_with_index do |src, i|
          pkg = src.to_s[%r{node_modules/((?:@[^/]+/)?[^/]+)/}, 1]
          next unless pkg && by_name[pkg]

          body = contents[i].to_s[0, 20_000]
          by_name[pkg].each do |name, _hint, re|
            m = body.match(re) or next
            add.call(name, m.captures.compact.first, bundle)
          end
        end
      end
      finish(found.values)
    end

    def finish(packages)
      packages.each { |p| p.note = "found in #{p.note.join(', ')}#{p.note.size >= 5 ? ' (and more)' : ''}" }
    end
  end
end
