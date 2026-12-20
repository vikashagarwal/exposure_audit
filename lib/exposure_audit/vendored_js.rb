# frozen_string_literal: true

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
      ["moment",               /moment/i,     /#{C}version : (\d+\.\d+\.\d+)/],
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
      found.values.each { |p| p.note = "found in #{p.note.join(', ')}#{p.note.size >= 5 ? ' (and more)' : ''}" }
    end
  end
end
