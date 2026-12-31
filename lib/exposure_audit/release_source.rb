# frozen_string_literal: true

module ExposureAudit
  # Was this gem version released the way the ones before it were? Someone who steals a maintainer's rubygems.org
  # key can push a gem, but not a tag to the project's repository, nor a release signed by the project's own
  # public build. So two things are compared with the version the project has now:
  #   no_tag    the versions before have a tag in the source repository, this one has none
  #   unsigned  the version before was signed by the project's public build (trusted publishing), this one is not
  # Only a change of habit is reported: a gem that never tagged or signed says nothing. About 2 in 100 honest
  # updates of well-known gems have no tag, so on its own this is a "medium".
  #
  # The repository is the one the OLD version names: the new one could name a copy with the right tag in it.
  module ReleaseSource
    HOSTS = /github\.com|gitlab\.com|codeberg\.org/.freeze
    REPO = %r{\Ahttps?://(?:www\.)?(#{HOSTS})/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[/#?](.*))?\z}.freeze
    ATTESTATIONS = "https://rubygems.org/api/v1/attestations/%s-%s.json"
    MAX_BYTES = 10 * 1_048_576
    HABIT = 2 # so many releases before this one must have a tag

    # What else in the same update makes a missing tag or signature a "high".
    TOGETHER = { network: "makes network calls", shell: "runs shell commands", env_dump: "reads every environment variable",
                 blob: "carries a long encoded blob", executables: "adds executables", dependencies: "adds dependencies" }.freeze

    module_function

    # versions: rubygems.org's list for the gem. found: the signals the review has so far.
    def signals(name, from, to, old_spec, new_spec, versions, found)
      out = [no_tag(name, from, to, old_spec, new_spec, versions), unsigned(name, from, to)].compact
      with = found.map { |s| TOGETHER[s[:id]] }.compact.uniq
      return out if out.empty? || (out.size < 2 && with.empty?)

      out.each { |s| s[:level] = "high" }
      out.first[:text] += ", and it now #{with.join(', ')}" unless with.empty?
      out
    end

    def no_tag(name, from, to, old_spec, new_spec, versions)
      return nil if prerelease?(to) || prerelease?(from)

      repo = repository(old_spec) or return nil
      before = ([from] + earlier(versions, to)).uniq
      list = tags(repo[:url])
      return nil unless before.all? { |v| list.any? { |t| tag_of?(t, name, v, repo[:shared]) } }
      return nil if tagged?(list, to)
      return nil if tagged?(tags(repo[:url], fresh: true), to) # tagged after the list was kept

      moved = repository(new_spec)
      return nil if moved && moved[:url] != repo[:url] && tagged?(tags(moved[:url]), to) # source_moved says so

      { level: "medium", id: :no_tag, where: [],
        text: "version #{to} has no tag in #{repo[:url].sub(%r{\Ahttps://}, '').sub(/\.git\z/, '')}, and #{before.first(3).join(', ')} #{before.size == 1 ? 'has' : 'have'} one: " \
              "it may not come from the project" }
    end

    def unsigned(name, from, to)
      return nil unless signed?(name, from) && !signed?(name, to)

      { level: "medium", id: :unsigned, where: [], text: "version #{to} is not signed by the project's public build, and #{from} was" }
    end

    def signed?(name, version)
      Array(Http.get_json(format(ATTESTATIONS, name, version), cache_ttl: 3600)).any?
    end

    # The releases just before `to`, newest first.
    def earlier(versions, to)
      time = ->(v) { v["created_at"].to_s }
      mine = versions.find { |v| v["number"] == to } or return []
      versions.reject { |v| v["prerelease"] || v["number"] == to || time.call(v) >= time.call(mine) }
              .sort_by(&time).reverse.map { |v| v["number"] }.uniq.first(HABIT)
    end

    # { url:, shared: } from a gem's own metadata; nil when it names no repository on a known host. shared: the
    # gem lives in a folder of it, so a plain "v1.2.3" there may be another gem's tag.
    def repository(spec)
      meta = spec.respond_to?(:metadata) ? spec.metadata || {} : {}
      [meta["source_code_uri"], spec.homepage, meta["changelog_uri"], meta["bug_tracker_uri"]].each do |uri|
        next unless uri.to_s =~ REPO

        url = "https://#{$1}/#{$2}/#{$3}.git"
        ref, folder = $4.to_s =~ %r{\A(?:-/)?tree/([^/]+)/(.+)} ? [$1, $2] : nil
        return { url: url, shared: folder && !ref.include?(spec.version.to_s) ? true : false }
      end
      nil
    end

    def prerelease?(version)
      version.to_s =~ /[a-z]/i ? true : false
    end

    # Any tag that ends in this version, whatever stands before it.
    def tagged?(list, version)
      forms = [version.to_s, version.to_s.sub(/(\.0)+\z/, "")].uniq.map { |v| Regexp.escape(plain(v)) }
      regex = /(\A|[^0-9.]|[^0-9]\.)(#{forms.join('|')})\z/
      list.any? { |t| plain(t) =~ regex }
    end

    # Is this the tag of that version of this gem: v1.2.3, release-1.2.3, my_gem-1.2.3, my_gem/v1.2.3.
    def tag_of?(tag, name, version, shared)
      text = plain(tag)
      ending = plain(version)
      return false unless text.end_with?(ending)

      before = text[0, text.size - ending.size]
      named = before.start_with?(plain(name))
      return false if shared && !named

      before = before[plain(name).size..-1] if named
      before =~ %r{\A[./]*(v|ver|version|releases?|rel|r|gem|ruby)?[./]*\z} ? true : false
    end

    def plain(text)
      text.to_s.downcase.tr("_-", "..")
    end

    # Names of a public repository's tags, asked for as `git ls-remote --tags` does, without needing git. Kept for
    # a day.
    def tags(url, fresh: false)
      file = Http.cache_file("#{url} tags")
      return JSON.parse(File.read(file, encoding: "UTF-8")) if !fresh && File.exist?(file) && Time.now - File.mtime(file) < 86_400

      body = "#{packet("command=ls-refs\n")}0001#{packet("ref-prefix refs/tags/\n")}0000"
      bytes = Http.get_bytes("#{url}/git-upload-pack", max_bytes: MAX_BYTES, body: body,
                                                       headers: { "Git-Protocol" => "version=2", "Content-Type" => "application/x-git-upload-pack-request" })
      list = bytes ? parse(bytes) : []
      FileUtils.mkdir_p(Http::CACHE_DIR)
      File.binwrite(file, JSON.generate(list))
      list
    end

    def packet(line)
      format("%04x", line.bytesize + 4) + line
    end

    # git's pkt-line answer: a four-digit hex length, then "<object id> refs/tags/<name>".
    def parse(bytes)
      out = []
      at = 0
      while at + 4 <= bytes.bytesize
        size = bytes.byteslice(at, 4).to_i(16)
        break if size.zero?

        line = size > 4 ? bytes.byteslice(at + 4, size - 4).to_s : ""
        out << Source.text($1).scrub if line =~ %r{\A\h{40,64} refs/tags/(\S+)}
        at += [size, 4].max
      end
      out
    end
  end
end
