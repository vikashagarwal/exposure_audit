# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# Many repositories keep the app in a subfolder (src/, web/, backend/) next to other code. The same app must get
# the same verdicts wherever it sits in the repository.
class SubfolderAppTest < Minitest::Test
  APP = {
    "Gemfile" => "source 'https://rubygems.org'\ngem 'nokogiri'\n",
    "Gemfile.lock" => "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.10.0)\n\nPLATFORMS\n  ruby\n\n" \
                      "DEPENDENCIES\n  nokogiri\n\nBUNDLED WITH\n   2.1.4\n",
    "config/application.rb" => "require 'rails/all'\nBundler.require(*Rails.groups)\n",
    "app/models/report.rb" => "class Report\n  def render(x, s)\n    Nokogiri::XSLT(s).transform(x)\n  end\nend\n",
    "public/js/purify.min.js" => "/*! @license DOMPurify 2.0.7 */\n",
    "app/views/layouts/app.html.erb" => "<script src=\"/js/purify.min.js\"></script>\n",
    "app/javascript/editor.js" => "export const clean = (html) => DOMPurify.sanitize(html);\n",
    "lib/charts/chartlib.js" => "x",
    "lib/charts/render.js" => "var lib = 'lib/charts/chartlib.js';\n",
    "lib/charts/image.rb" => "system('phantomjs', 'lib/charts/render.js')\n"
  }.freeze

  def verdicts(prefix)
    Dir.mktmpdir do |dir|
      APP.each do |name, body|
        path = File.join(dir, prefix, name)
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, body)
      end
      src = ExposureAudit::Source.new(dir)
      lock = ExposureAudit::Lockfiles.parse_gemfile_lock(src.read("#{prefix}Gemfile.lock"), "#{prefix}Gemfile.lock", src)
      exp = ExposureAudit::Exposure.new(src, [lock])
      gem = lock.packages.find { |p| p.name == "nokogiri" }
      ruby = ExposureAudit::Finding.new(id: "GHSA-r", kind: :package, severity: "HIGH", details: "Code execution in `Nokogiri::XSLT`.",
                                        affects: [{ package: "nokogiri", version: "1.10.0", ecosystem: "RubyGems", lockfile: gem.lockfile,
                                                    origin: gem.origin, direct: gem.direct, dev: gem.dev, note: gem.note,
                                                    parents: gem.parents, fixed_in: [] }])
      copy = ExposureAudit::Finding.new(id: "GHSA-j", kind: :package, severity: "HIGH", details: "XSS in `DOMPurify.sanitize`.",
                                        affects: [{ package: "dompurify", version: "2.0.7", ecosystem: "npm", origin: :vendored_js,
                                                    lockfile: "#{prefix}public/js/purify.min.js",
                                                    note: "found in #{prefix}public/js/purify.min.js", fixed_in: [] }])
      server = ExposureAudit::Finding.new(id: "GHSA-s", kind: :package, severity: "HIGH",
                                          affects: [{ package: "highcharts", version: "4.0.4", ecosystem: "npm", origin: :vendored_js,
                                                      lockfile: "#{prefix}lib/charts/chartlib.js",
                                                      note: "found in #{prefix}lib/charts/chartlib.js", fixed_in: [] }])
      { ruby: exp.assess(ruby), copy: exp.assess(copy), server: exp.assess(server) }
    end
  end

  def test_an_app_in_a_subfolder_gets_the_same_verdicts_as_at_the_root
    root = verdicts("")
    sub = verdicts("src/")
    assert_equal "Yes", root[:ruby][:verdict], root[:ruby][:reason]
    assert_equal "Yes", root[:copy][:verdict], root[:copy][:reason]
    assert_includes root[:server][:reason], "run on the server"
    %i[ruby copy].each { |k| assert_equal root[k][:verdict], sub[k][:verdict], "#{k}: #{sub[k][:reason]}" }
    assert_includes sub[:server][:reason], "run on the server"
  end
end
