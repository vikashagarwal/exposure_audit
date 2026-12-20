# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# How the app's own use of the code an advisory names is found: real calls count, comments and common words do not.
class NamedCodeTest < Minitest::Test
  LOCK = "GEM\n  remote: https://rubygems.org/\n  specs:\n    imgkit (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  imgkit\n\n" \
         "BUNDLED WITH\n   2.1.4\n"

  def assess(files, details)
    Dir.mktmpdir do |dir|
      base = { "Gemfile" => "source 'https://rubygems.org'\ngem 'imgkit'\n", "Gemfile.lock" => LOCK,
               "config/application.rb" => "require 'rails/all'\nBundler.require(*Rails.groups)\n" }
      base.merge(files).each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      src = ExposureAudit::Source.new(dir)
      lock = ExposureAudit::Lockfiles.parse_gemfile_lock(src.read("Gemfile.lock"), "Gemfile.lock", src)
      p = lock.packages.find { |x| x.name == "imgkit" }
      f = ExposureAudit::Finding.new(id: "GHSA-n", kind: :package, severity: "HIGH", details: details,
                                     affects: [{ package: p.name, version: p.version, ecosystem: "RubyGems", lockfile: p.lockfile,
                                                 origin: p.origin, direct: p.direct, dev: p.dev, note: p.note, parents: p.parents, fixed_in: [] }])
      ExposureAudit::Exposure.new(src, [lock]).assess(f)
    end
  end

  def test_a_comment_that_mentions_the_named_code_is_not_a_call
    v = assess({ "app/models/photo.rb" => "class Photo\n  # Imgkit::Resizer is used by the old importer\nend\n" },
               "Path traversal in `Imgkit::Resizer`.")
    assert_equal "Likely", v[:verdict], v[:reason]
    v = assess({ "app/models/photo.rb" => "class Photo\n  def thumb = Imgkit::Resizer.new(path)\nend\n" },
               "Path traversal in `Imgkit::Resizer`.")
    assert_equal "Yes", v[:verdict], v[:reason]
  end

  def test_a_common_word_does_not_count_when_the_advisory_names_the_library_code
    details = "Code injection when `Imgkit::Resizer` passes options to `public_send` and `Authorization`."
    v = assess({ "app/models/photo.rb" => "class Photo\n  def x(m) = obj.public_send(m)\n  Authorization = 1\nend\n" }, details)
    assert_equal "Likely", v[:verdict], v[:reason]
    v = assess({ "app/models/photo.rb" => "class Photo\n  def x = Imgkit::Resizer.new(path)\nend\n" }, details)
    assert_equal "Yes", v[:verdict], v[:reason]
  end

  # Another library's class that only ends the same way (Signet::OAuth2::Client for OAuth2::Client) is not the named code.
  def test_a_longer_namespace_that_ends_the_same_is_not_the_named_code
    v = assess({ "app/models/cal.rb" => "class Cal\n  def c = Other::Imgkit::Resizer.new(x)\nend\n" }, "Path traversal in `Imgkit::Resizer`.")
    assert_equal "Likely", v[:verdict], v[:reason]
    v = assess({ "app/models/cal.rb" => "class Cal\n  def c = ::Imgkit::Resizer.new(x)\nend\n" }, "Path traversal in `Imgkit::Resizer`.")
    assert_equal "Yes", v[:verdict], v[:reason]
  end
end
