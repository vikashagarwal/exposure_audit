# frozen_string_literal: true

require "open3"
require "find"

module ExposureAudit
  # The project being scanned: either the files on disk, or a git ref read without a checkout
  # (--ref origin/main), so a scan never depends on which branch is checked out.
  class Source
    SKIP_DIRS = %w[node_modules .git tmp log coverage .bundle].freeze

    attr_reader :root, :ref

    def initialize(root, ref: nil)
      @root = File.expand_path(root)
      @ref = ref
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
    # so every parser sees the same text on every OS. Works on the bytes: invalid UTF-8 cannot raise here.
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
    # scanning the working tree); a plain walk otherwise. node_modules and the like are skipped.
    def files
      @files ||= begin
        list = if @ref
          out, = Open3.capture2("git", "-C", @root, "ls-tree", "-r", "--name-only", "-z", @ref)
          out.split("\0")
        elsif @git
          out, = Open3.capture2("git", "-C", @root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
          out.split("\0").select { |f| File.file?(File.join(@root, f)) }
        else
          walk
        end
        list.reject { |f| f.split("/").any? { |part| SKIP_DIRS.include?(part) } }.sort
      end
    end

    def read(path)
      if @ref
        out, status = Open3.capture2("git", "-C", @root, "show", "#{@ref}:#{path}", binmode: true)
        status.success? ? Source.text(out) : nil
      else
        full = File.join(@root, path)
        File.file?(full) ? Source.text(File.binread(full)) : nil
      end
    end

    # First bytes of a file (for version banners in vendored libraries).
    def head(path, bytes = 4096)
      if @ref
        data = read(path)
        data && data[0, bytes]
      else
        full = File.join(@root, path)
        File.file?(full) ? Source.text(File.open(full, "rb") { |f| f.read(bytes) }.to_s) : nil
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

    # Lines matching an extended regex in the given directories (relative), as [path, line_no, text].
    # Uses git grep when it can (fast on big repos), a Ruby search otherwise.
    # only_matching: return just the matched text (git grep -o), for long minified lines.
    def grep(regex, dirs: ["."], globs: nil, limit: 20, only_matching: false)
      dirs = dirs.map { |d| d.sub(%r{\A\./?}, "") }.map { |d| d.empty? ? "." : d }
      hits = @git ? git_grep(regex, dirs, globs, only_matching) : ruby_grep(regex, dirs, globs, only_matching)
      hits.reject { |path, _, _| path.split("/").any? { |part| SKIP_DIRS.include?(part) } }.first(limit)
    end

    private
      def walk
        out = []
        Find.find(@root) do |full|
          rel = full[@root.size..-1].to_s.sub(%r{\A/}, "")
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

      def git_grep(regex, dirs, globs, only_matching)
        ruby_re = Regexp.new(regex)
        args = ["git", "-C", @root, "grep", "-n", "-I", "-E", "--no-color"]
        args << "-o" if only_matching
        args << "--untracked" unless @ref
        args.concat(["-e", Source.posix(regex)])
        args << @ref if @ref
        args << "--"
        specs = dirs.flat_map do |d|
          globs ? globs.map { |g| d == "." ? ":(glob)**/#{g}" : ":(glob)#{d}/**/#{g}" } : [d]
        end
        args.concat(specs)
        args << ":(exclude,glob)**/node_modules/**"
        out, = Open3.capture2(*args)
        out.force_encoding("UTF-8").scrub.each_line.map do |line|
          line = line.sub(/\A#{Regexp.escape(@ref)}:/, "") if @ref
          path, no, text = line.split(":", 3)
          text = text.to_s.strip.force_encoding("UTF-8").scrub
          next if !only_matching && text !~ ruby_re

          [path, no.to_i, only_matching ? text : text[0, 200]]
        end.compact
      end

      def ruby_grep(regex, dirs, globs, only_matching)
        re = Regexp.new(regex)
        out = []
        files.each do |f|
          next unless dirs.include?(".") || dirs.any? { |d| f.start_with?("#{d}/") }
          next if globs && globs.none? { |g| File.fnmatch(g, File.basename(f), File::FNM_EXTGLOB) }
          text = read(f) or next
          next unless text.valid_encoding?
          text.each_line.with_index(1) do |l, i|
            next unless l.valid_encoding?

            if only_matching
              l.scan(re) { out << [f, i, Regexp.last_match(0)] }
            elsif l =~ re
              out << [f, i, l.strip[0, 200]]
            end
          end
          break if out.size > 5000
        end
        out
      end
  end
end
