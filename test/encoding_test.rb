# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# Files that are not valid UTF-8 (a Latin-1 comment, a binary tail, a character cut in two by a size limit) are
# read like any other: from disk and from a git ref, and by every check.
class EncodingTest < Minitest::Test
  EA = ExposureAudit
  LATIN1 = "caf\xE9".b.freeze

  # Yields the files as a plain folder, then as a git ref.
  def each_source(files)
    Dir.mktmpdir do |dir|
      files.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.binwrite(File.join(dir, name), body)
      end
      yield EA::Source.new(dir), "disk"
      git = ["git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"]
      system(*git, "init", "-q", out: File::NULL, err: File::NULL) or skip("git is not installed")
      system(*git, "add", "-A") && system(*git, "commit", "-qm", "x") or flunk("git commit failed")
      yield EA::Source.new(dir, ref: "HEAD"), "git ref"
    end
  end

  def names(packages)
    packages.map { |p| [p.name, p.version] }
  end

  def test_a_copied_library_with_invalid_bytes
    banner = "/*! DataTables 1.10.0 */\n".b
    cut = banner + "x".b * (19_999 - banner.bytesize) + "\u00E9".b # the 20,000th byte is half of it
    [banner + "\xFF\xFE".b, cut].each do |body|
      each_source("public/datatables.js" => body) do |src, from|
        assert_equal [["datatables.net", "1.10.0"]], names(EA::VendoredJs.find(src, EA::Config.new)), from
        assert src.head("public/datatables.js", 20_000).valid_encoding?, from
      end
    end
  end

  def test_a_bundle_and_a_source_map_with_invalid_bytes
    map = '{"sources":["node_modules/jquery/a.js"],"sourcesContent":["/*! jQuery v3.4.1 */ '.b + LATIN1 + '"]}'.b
    { "public/app.js" => "x".b * 21_000 + "\n/*! jQuery v3.4.1 */\n".b + LATIN1, "public/app.js.map" => map }.each do |name, body|
      each_source(name => body) do |src, from|
        assert_equal [["jquery", "3.4.1"]], names(EA::VendoredJs.find_in_bundles(src, EA::Config.new)), "#{name}, #{from}"
      end
    end
  end

  def test_runtime_and_service_files_with_invalid_bytes
    comment = "# ".b + LATIN1 + "\n".b
    { "Gemfile" => comment + "ruby \"3.1.0\"\n".b, "Dockerfile" => comment + "FROM ruby:3.1.0\n".b, ".tool-versions" => comment + "ruby 3.1.0\n".b,
      "docker-compose.yml" => comment + "services:\n  a:\n    image: ruby:3.1.0\n".b }.each do |name, body|
      each_source(name => body) do |src, from|
        assert_equal [["ruby", "3.1.0"]], EA::Runtimes.detect(src, []).map { |p| [p.runtime, p.version] }, "#{name}, #{from}"
        EA::Runtimes.detect_services(src)
      end
    end
  end

  def test_lockfiles_with_invalid_bytes
    comment = "# ".b + LATIN1 + "\n".b
    files = { "requirements.txt" => comment + "flask==0.12\n".b, "yarn.lock" => comment + "a@^1:\n  version \"1.0.0\"\n".b,
              ".github/workflows/ci.yml" => comment + "steps:\n  - uses: a/b@v1.0.0\n".b }
    each_source(files) do |src, from|
      manifests = EA::Lockfiles.read_all(src)
      assert_equal [], manifests.map(&:error).compact, from
      assert_equal [["a", "1.0.0"], ["a/b", "1.0.0"], ["flask", "0.12"]], names(manifests.flat_map(&:packages)).sort, from
    end
  end

  # A search of a plain folder finds what git grep finds: every text file, no binary one.
  def test_a_search_reads_text_with_invalid_bytes_and_skips_binary_files
    files = { "a.erb" => LATIN1 + "\nneedle ".b + LATIN1 + "\n".b, "b.rb" => "needle\n", "logo.png" => "\x89PNG\r\n\x1A\n\0\0\0 needle \xFF".b }
    each_source(files) do |src, from|
      assert_equal [["a.erb", 2, "needle caf\uFFFD"], ["b.rb", 1, "needle"]], src.grep("needle").sort, from
    end
  end

  def test_a_script_tag_in_a_layout_with_invalid_bytes
    tag = "<script src=\"https://code.jquery.com/jquery-3.4.1.min.js\"></script>\n"
    each_source("app/views/layouts/application.html.erb" => "<!-- ".b + LATIN1 + " -->\n".b + tag.b) do |src, from|
      assert_equal [["jquery", "3.4.1"]], names(Array(EA::Assets.find(src, [], EA::Config.new)).flat_map(&:packages)), from
    end
  end

  # On Linux a file can have such a name; macOS and Windows refuse it on disk, but not in a git ref.
  def test_a_file_name_with_invalid_bytes
    Dir.mktmpdir do |dir|
      File.binwrite(File.join(dir, "Dockerfile"), "FROM ruby:3.1.0\n")
      on_disk = begin
        File.binwrite(File.join(dir, LATIN1 + ".js".b), "x")
        true
      rescue SystemCallError
        false
      end
      check = lambda do |src|
        assert src.files.all?(&:valid_encoding?)
        assert_includes src.files, "caf\uFFFD.js" if on_disk || src.ref
        assert_equal [["ruby", "3.1.0"]], EA::Runtimes.detect(src, EA::Lockfiles.read_all(src)).map { |p| [p.runtime, p.version] }
        assert_equal [], EA::VendoredJs.find_in_bundles(src, EA::Config.new)
      end
      check.call(EA::Source.new(dir))
      git = ["git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
      system(*git, "init", "-q", out: File::NULL, err: File::NULL) or skip("git is not installed")
      system(*git, "add", "Dockerfile") or flunk("git add failed")
      blob, = Open3.capture2(*git, "hash-object", "-w", "--stdin", stdin_data: "x")
      Open3.capture2(*git, "update-index", "-z", "--index-info", stdin_data: "100644 #{blob.strip}\t".b + LATIN1 + ".js\0".b, binmode: true)
      system(*git, "commit", "-qm", "x") or flunk("git commit failed")
      check.call(EA::Source.new(dir))
      check.call(EA::Source.new(dir, ref: "HEAD"))
    end
  end

  def test_a_gem_with_a_file_in_another_encoding_is_still_reviewed
    gem = StringIO.new("".b)
    data = StringIO.new("".b)
    Gem::Package::TarWriter.new(data) { |t| t.add_file_simple("lib/a.rb", 0o644, 13) { |f| f.write("eval(x) # ".b + "\xE9\xE8\n".b) } }
    spec = Gem::Specification.new { |s| s.name = "a"; s.version = "1.0.0"; s.summary = "a"; s.authors = ["a"] }
    Gem::Package::TarWriter.new(gem) do |t|
      { "metadata.gz" => spec.to_yaml, "data.tar.gz" => data.string }.each do |name, body|
        packed = Gem.respond_to?(:gzip) ? Gem.gzip(body) : Gem::Util.gzip(body)
        t.add_file_simple(name, 0o644, packed.bytesize) { |f| f.write(packed) }
      end
    end
    files = EA::GemDiff.read_gem(gem.string)[:files]
    assert_equal ["lib/a.rb"], EA::GemDiff.hits(files, /\beval\(/).map(&:first)
  end

  def test_a_tag_name_with_invalid_bytes_can_be_saved
    tags = EA::ReleaseSource.parse(EA::ReleaseSource.packet("#{'a' * 40} refs/tags/v1-".b + LATIN1 + "\n".b))
    assert_equal ["v1-caf\uFFFD"], JSON.parse(JSON.generate(tags))
  end
end
