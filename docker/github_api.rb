# frozen_string_literal: true

require "net/http"
require "json"
require "uri"

module ExposureAudit
  # The two things the Action writes to GitHub, both off unless asked for: one comment on the pull request, kept
  # up to date, and a badge on a branch of its own.
  class GithubApi
    BADGE_BRANCH = "exposure-audit-badge"
    BADGE_COMMIT = "exposure_audit badge"
    PAGES = 10 # of 100 comments

    class Refused < Error; end

    def initialize(token, repo, api: nil)
      raise Error, "there is no token (input `token`)" if token.to_s.empty?
      raise Error, "GITHUB_REPOSITORY is not set" unless repo.to_s =~ %r{\A[\w.-]+/[\w.-]+\z}

      @token = token
      @repo = repo
      @api = api.to_s.empty? ? "https://api.github.com" : api
    end

    # Updates the comment that starts with the marker, or adds it. Someone else's comment is never touched, whatever
    # it starts with. create: false only updates. Returns :added, :updated or nil.
    def comment(number, marker, text, create: true)
      body = { body: "#{marker}\n#{text}"[0, 65_000] }
      if (mine = find_comment(number, marker))
        call(:patch, "issues/comments/#{mine['id']}", body: body) unless mine["body"].to_s.tr("\r", "").strip == body[:body].strip
        :updated
      elsif create
        call(:post, "issues/#{number}/comments", body: body)
        :added
      end
    end

    def find_comment(number, marker)
      1.upto(PAGES) do |page|
        list = Array(call(:get, "issues/#{number}/comments?per_page=100&page=#{page}"))
        mine = list.find { |c| c["body"].to_s.start_with?("#{marker}\n", "#{marker}\r\n") && (c["user"] || {})["type"] == "Bot" }
        return mine if mine
        return nil if list.size < 100
      end
      nil
    end

    # One commit without a parent, so the branch never grows. A branch of that name that is not ours is left alone.
    def badge(file, svg)
      ref = call(:get, "git/ref/heads/#{BADGE_BRANCH}", missing: true)
      old = ref && call(:get, "git/commits/#{ref['object']['sha']}")
      raise Error, "the branch #{BADGE_BRANCH} holds something else" if old && !old["message"].to_s.start_with?(BADGE_COMMIT)

      tree = { tree: [{ path: file, mode: "100644", type: "blob", content: svg }] }
      tree[:base_tree] = old["tree"]["sha"] if old # other apps of the repository have their badge there too
      tree = call(:post, "git/trees", body: tree)
      return if old && old["tree"]["sha"] == tree["sha"]

      commit = call(:post, "git/commits", body: { message: BADGE_COMMIT, tree: tree["sha"], parents: [] })
      if old
        call(:patch, "git/refs/heads/#{BADGE_BRANCH}", body: { sha: commit["sha"], force: true })
      else
        call(:post, "git/refs", body: { ref: "refs/heads/#{BADGE_BRANCH}", sha: commit["sha"] })
      end
    end

    def call(verb, path, body: nil, missing: false)
      uri = URI("#{@api}/repos/#{@repo}/#{path}")
      req = Net::HTTP.const_get(verb.to_s.capitalize).new(uri)
      req["Authorization"] = "Bearer #{@token}"
      req["Accept"] = "application/vnd.github+json"
      req["X-GitHub-Api-Version"] = "2022-11-28"
      req["User-Agent"] = Http::USER_AGENT
      req.body = JSON.generate(body) if body
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 15, read_timeout: 30) { |http| http.request(req) }
      return JSON.parse(res.body) if res.code.start_with?("2")
      return nil if missing && res.code == "404"

      said = (JSON.parse(res.body)["message"] rescue nil).to_s[0, 150]
      raise (%w[401 403 404].include?(res.code) ? Refused : Error), "GitHub answered #{res.code} #{said}".strip
    rescue SocketError, SystemCallError, Timeout::Error, OpenSSL::SSL::SSLError, EOFError, JSON::ParserError => e
      raise Error, "GitHub could not be reached (#{e.class})"
    end
  end
end
