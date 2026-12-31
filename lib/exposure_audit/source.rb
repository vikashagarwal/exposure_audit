# frozen_string_literal: true

require "open3"
require "find"

module ExposureAudit
  # The project being scanned: either the files on disk, or a git ref read without a checkout
  # (--ref origin/main), so a scan never depends on which branch is checked out.
  class Source
    SKIP_DIRS = %w[node_modules .git tmp log coverage .bundle].freeze

    attr_reader :root, :ref
    # Globs (paths.exclude) that every search leaves out, as Config#excluded? reads them.
    attr_reader :exclude

    # Whether a path matches one exclude glob: "dir/**" (or "**/dir/**") is everything under a folder that
    # matches; others are globs ("**/fixtures/*.lock").
    def self.glob_match?(glob, path)
      g = glob.to_s
      flags = File::FNM_PATHNAME | File::FNM_EXTGLOB
      return true if File.fnmatch(g, path, flags)
      return false unless g.end_with?("/**")

      base = g[0..-4]
      parts = path.split("/")[0..-2]
      (1..parts.size).any? { |n| File.fnmatch(base, parts.first(n).join("/"), flags) }
    end

    def initialize(root, ref: nil)
      @root = File.expand_path(root)
      @ref = ref
      @exclude = []
      @grep_cache = {}
      # A git checkout only when the folder is the repository's top level: a project copied inside another
      # repo (a fixture, a monorepo's vendored app) is read from disk.
      @git = begin
        top, _err, st = Open3.capture3("git", "-C", @root, "rev-parse", "--show-toplevel")
        st.success? && File.realpath(top.strip) == File.realpath(@root)
      rescue Errno::ENOENT
        false # git is not installed: read the files from disk
      end
      raise Error, "--ref needs a git repository: #{@root}" if @ref && !@git
      if @ref && !system("git", "-C", @root, "rev-parse", "--verify", "--quiet", "#{@ref}^{commit}", out: File::NULL)
        raise Error, "unknown git ref: #{@ref}"
      end
    end

    # File bytes as UTF-8 text with Windows line endings (CRLF, from a checkout with core.autocrlf) made LF,
    # so every parser sees the same text on every OS. Works on the bytes: invalid UTF-8 cannot raise here, but a
    # regex on it does, so callers scrub what they hand on.
    def self.text(bytes)
      s = bytes.frozen? ? bytes.dup : bytes
      s.force_encoding(Encoding::BINARY)
      s.gsub!("\r\n".b, "\n".b) if s.include?("\r".b)
      s.force_encoding(Encoding::UTF_8)
    end

    def git?
      @git
    end

    def label
      if @ref
        sha, = Open3.capture2("git", "-C", @root, "rev-parse", "--short=11", @ref)
        "#{@ref} (#{sha.strip})"
      elsif @git
        branch, = Open3.capture3("git", "-C", @root, "rev-parse", "--abbrev-ref", "HEAD")
        sha, = Open3.capture3("git", "-C", @root, "rev-parse", "--short=11", "HEAD")
        return "working tree (no commits yet)" if sha.strip.empty?

        dirty, = Open3.capture2("git", "-C", @root, "status", "--porcelain", "--untracked-files=no")
        "working tree on #{branch.strip} (#{sha.strip}#{dirty.strip.empty? ? '' : ', with uncommitted changes'})"
      else
        "files on disk"
      end
    end

    # Every file path relative to root. Tracked files for git (plus untracked ones on disk when
    # scanning the working tree); a plain walk otherwise. node_modules and the like are skipped. A name that is
    # not UTF-8 is listed with U+FFFD in it, so that file itself cannot be read.
    def files
      @files ||= begin
        list = if @ref
          out, = Open3.capture2("git", "-C", @root, "ls-tree", "-r", "--name-only", "-z", @ref)
          names(out)
        elsif @git
          out, = Open3.capture2("git", "-C", @root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
          names(out).select { |f| File.file?(File.join(@root, f)) }
        else
          walk
        end
        list.map(&:scrub).reject { |f| f.split("/").any? { |part| SKIP_DIRS.include?(part) } }.sort
      end
    end

    # A file's text, always valid UTF-8: bytes that are not (a Latin-1 comment) become U+FFFD.
    def read(path)
      if @ref
        out, status = Open3.capture2("git", "-C", @root, "show", "#{@ref}:#{path}", binmode: true, err: File::NULL)
        status.success? ? Source.text(out).scrub : nil
      else
        full = File.join(@root, path)
        File.file?(full) ? Source.text(File.binread(full)).scrub : nil
      end
    end

    # First bytes of a file (for version banners in vendored libraries), scrubbed: the cut can split a character.
    def head(path, bytes = 4096)
      if @ref
        data = read(path)
        data && data[0, bytes]
      else
        full = File.join(@root, path)
        File.file?(full) ? Source.text(File.open(full, "rb") { |f| f.read(bytes) }.to_s).scrub : nil
      end
    end

    # The first `bytes` of each file, { path => text }, in one pass (git cat-file --batch for a ref).
    def heads(paths, bytes = 20_000)
      return {} if paths.empty?
      return paths.map { |p| [p, head(p, bytes)] }.to_h unless @ref

      out = {}
      Open3.popen2("git", "-C", @root, "cat-file", "--batch") do |stdin, stdout, _wait|
        writer = Thread.new do
          paths.each { |p| stdin.puts("#{@ref}:#{p}") }
          stdin.close
        end
        paths.each do |p|
          header = stdout.gets or break
          next if header.include?("missing")

          size = header.split.last.to_i
          data = stdout.read(size)
          stdout.read(1)
          out[p] = Source.text(data.to_s[0, bytes]).scrub
        end
        writer.join
      end
      out
    end

    def exclude=(globs)
      @exclude = Array(globs).map(&:to_s).reject(&:empty?)
      @grep_cache = {}
    end

    # Lines matching an extended regex in the given directories (relative), as [path, line_no, text].
    # Uses git grep when it can (fast on big repos), a Ruby search otherwise. The same search is run once
    # per scan: later calls get the saved answer.
    # only_matching: return just the matched text (git grep -o), for long minified lines.
    # exclude: extra globs to leave out (git pathspec globs, e.g. "**/spec/**"); a speed-up only, so pass
    # paths the caller would throw away anyway. limit: nil returns every hit.
    def grep(regex, dirs: ["."], globs: nil, limit: 20, only_matching: false, exclude: nil)
      hits = all_hits(regex, dirs, globs, only_matching, Array(exclude))
      hits = hits.first(limit) if limit
      only_matching ? hits : hits.map { |p, n, t| [p, n, t[0, 200]] }
    end

    # Like grep, for many searches over the same files: one search for `prefilter` (which every wanted line
    # also matches: a regex such as "\.js", or an Array of plain strings, any of which a line holds), then
    # `regex` checked in Ruby on those lines. Returns what grep(regex, ...) would. needle: a plain string
    # every match contains, checked before the regex (much faster on long minified lines).
    def grep_within(prefilter, regex, dirs: ["."], globs: nil, limit: 20, exclude: nil, needle: nil)
      re = Regexp.new(regex)
      out = []
      all_hits(prefilter, dirs, globs, false, Array(exclude), nil).each do |hit|
        next if needle && !hit[2].include?(needle)
        next unless hit[2] =~ re

        out << [hit[0], hit[1], hit[2][0, 200]]
        break if limit && out.size >= limit
      end
      out
    end

    private
      # The file names in git's NUL-separated output, split as bytes: one bad name cannot raise here.
      def names(out)
        out.b.split("\0".b).map { |f| f.force_encoding(Encoding::UTF_8) }
      end

      # regex: an extended regex, or an Array of plain strings (any of them). cap: the most hits a Ruby
      # search collects (git grep has none).
      def all_hits(regex, dirs, globs, only_matching, exclude, cap = 5000)
        dirs = dirs.map { |d| d.sub(%r{\A\./?}, "") }.map { |d| d.empty? ? "." : d }
        key = [regex, dirs, globs, only_matching, exclude, cap]
        @grep_cache[key] ||= begin
          skip = @exclude + exclude
          hits = @git ? git_grep(regex, dirs, globs, only_matching, skip) : ruby_grep(regex, dirs, globs, only_matching, skip, cap)
          hits.reject do |path, _, _|
            path.split("/").any? { |part| SKIP_DIRS.include?(part) } || @exclude.any? { |g| Source.glob_match?(g, path) }
          end
        end
      end

      def walk
        out = []
        Find.find(@root) do |full|
          rel = full[@root.size..-1].to_s.scrub.sub(%r{\A/}, "")
          if File.directory?(full)
            Find.prune if SKIP_DIRS.include?(File.basename(full)) && full != @root
            next
          end
          out << rel
        end
        out
      end

      # git grep -E is POSIX ERE (no \\s, \\b, (?:, lazy quantifiers on Apple's git), so the pattern is
      # loosened for git and every hit is checked again with the real Ruby regex.
      def self.posix(regex)
        regex.gsub("(?:", "(").gsub("\\s", "[[:space:]]").gsub("\\S", "[^[:space:]]").gsub("\\d", "[0-9]")
             .gsub("\\w", "[[:alnum:]_]").gsub("\\b", "").gsub("*?", "*").gsub("+?", "+").gsub("??", "?")
      end

      def git_grep(regex, dirs, globs, only_matching, skip)
        fixed = regex.is_a?(Array)
        ruby_re = fixed ? Regexp.union(regex) : Regexp.new(regex)
        args = ["git", "-C", @root, "grep", "-n", "-I", fixed ? "-F" : "-E", "--no-color"]
        args << "-o" if only_matching
        args << "--untracked" unless @ref
        if fixed
          regex.each { |r| args.concat(["-e", r]) }
        else
          args.concat(["-e", Source.posix(regex)])
        end
        args << @ref if @ref
        args << "--"
        specs = dirs.flat_map do |d|
          globs ? globs.map { |g| d == "." ? ":(glob)**/#{g}" : ":(glob)#{d}/**/#{g}" } : [d]
        end
        args.concat(specs)
        args << ":(exclude,glob)**/node_modules/**"
        # Only globs: a plain name would leave out a whole folder, where paths.exclude means that one path.
        skip.each { |g| args << ":(exclude,glob)#{g}" if g.include?("*") }
        out, = Open3.capture2(*args)
        out.force_encoding("UTF-8").scrub.each_line.map do |line|
          line = line.sub(/\A#{Regexp.escape(@ref)}:/, "") if @ref
          path, no, text = line.split(":", 3)
          text = text.to_s.strip.force_encoding("UTF-8").scrub
          next if !only_matching && text !~ ruby_re

          [path, no.to_i, text]
        end.compact
      end

      def ruby_grep(regex, dirs, globs, only_matching, skip, cap = 5000)
        re = regex.is_a?(Array) ? Regexp.union(regex) : Regexp.new(regex)
        out = []
        files.each do |f|
          next unless dirs.include?(".") || dirs.any? { |d| f.start_with?("#{d}/") }
          next if globs && globs.none? { |g| File.fnmatch(g, File.basename(f), File::FNM_EXTGLOB) }
          next if skip.any? { |g| Source.glob_match?(g, f) }
          text = read(f) or next
          next if text[0, 8000].include?("\0") # a binary file, as git grep -I tells them
          text.each_line.with_index(1) do |l, i|
            if only_matching
              l.scan(re) { out << [f, i, Regexp.last_match(0)] }
            elsif l =~ re
              out << [f, i, l.strip]
            end
          end
          break if cap && out.size > cap
        end
        out
      end
  end
end
