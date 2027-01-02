# frozen_string_literal: true

require "test_helper"

# The download cache when two scans run at the same time, or when one was stopped while it was writing.
class HttpCacheTest < Minitest::Test
  H = ExposureAudit::Http
  URL = "https://example.test/list.json"

  def stub(object, name, value)
    original = object.method(name)
    object.define_singleton_method(name) do |*args, **opts|
      next value unless value.respond_to?(:call)

      opts.empty? ? value.call(*args) : value.call(*args, **opts) # Ruby 2.3 passes an empty **opts on as a hash
    end
    yield
  ensure
    object.define_singleton_method(name, original)
  end

  # Runs the block with the cache in an empty folder; gives it the path that every download is kept at.
  def with_cache
    Dir.mktmpdir do |dir|
      file = File.join(dir, "cache", "kept.json")
      stub(H, :cache_file, file) { yield file }
    end
  end

  def broken(file, text)
    FileUtils.mkdir_p(File.dirname(file))
    File.binwrite(file, text)
  end

  def files_in(dir)
    Dir.entries(dir) - %w[. ..]
  end

  def test_a_half_written_file_is_downloaded_again
    ["", '{"versions": {"4.18'].each do |half|
      with_cache do |file|
        broken(file, half)
        calls = 0
        stub(H, :request, ->(*) { calls += 1; { "a" => 1 } }) do
          2.times { assert_equal({ "a" => 1 }, H.get_json(URL, cache_ttl: 60)) }
        end
        assert_equal 1, calls, "the good answer is kept"
      end
    end
  end

  def test_the_github_actions_list_and_a_repository_s_tags_too
    with_cache do |file|
      broken(file, "[{")
      stub(H, :get_bytes, nil) do
        # Asked for again, and OSV.dev has no such list here: not "could not be read".
        error = assert_raises(ExposureAudit::Error) { ExposureAudit::GithubActions.advisories }
        assert_includes error.message, "was not found"
        assert_equal [], ExposureAudit::ReleaseSource.tags("https://github.com/a/b")
      end
      assert_equal "[]", File.read(file)
    end
  end

  # Another scan that reads the cache meanwhile finds the old file or the new one, never a part of it.
  def test_a_file_is_complete_as_soon_as_it_is_there
    with_cache do |file|
      seen = []
      write = File.method(:binwrite)
      stub(File, :binwrite, ->(path, text) { seen << [path, File.exist?(file)]; write.call(path, text) }) do
        stub(H, :request, { "a" => 1 }) { H.get_json(URL, cache_ttl: 60) }
      end
      assert_equal [false], seen.map(&:last)
      refute_equal file, seen.first.first
      assert_equal File.dirname(file), File.dirname(seen.first.first), "a file cannot be renamed to another drive"
      assert_equal ["kept.json"], files_in(File.dirname(file))
    end
  end

  def test_two_scans_at_once
    with_cache do |file|
      text = JSON.generate("a" => "x" * 300_000)
      H.store(file, text)
      writers = Array.new(3) { Thread.new { 40.times { H.store(file, text) } } }
      sizes = Array.new(300) { File.size(file) }
      writers.each(&:join)
      assert_equal [text.bytesize], sizes.uniq unless Gem.win_platform?
      assert_equal text, File.binread(file)
      assert_equal ["kept.json"], files_in(File.dirname(file))
    end
  end

  # A full disk or a home folder that cannot be written is no reason to lose the answer.
  def test_the_answer_counts_when_it_cannot_be_kept
    with_cache do |file|
      stub(File, :binwrite, ->(*) { raise Errno::ENOSPC }) do
        stub(H, :request, { "a" => 1 }) { assert_equal({ "a" => 1 }, H.get_json(URL, cache_ttl: 60)) }
      end
      refute File.exist?(file)
    end
  end

  def test_a_gem_file_is_kept_whole
    Dir.mktmpdir do |dir|
      kept = []
      stub(H, :store, ->(file, bytes) { kept << [File.basename(file), bytes] }) do
        stub(H, :get_bytes, "gem bytes") { assert_equal "gem bytes", ExposureAudit::GemDiff.fetch("made-up-#{File.basename(dir)}", "1.0") }
      end
      assert_equal "gem bytes", kept.first.last
    end
  end
end
