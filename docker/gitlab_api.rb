# frozen_string_literal: true

require "net/http"
require "json"
require "uri"

module ExposureAudit
  # The one thing written to GitLab, and only with a token the project gives: a comment on the merge request, kept
  # up to date. The job's own token (CI_JOB_TOKEN) can read comments but not write them.
  class GitlabApi
    PAGES = 10 # of 100 comments

    class Refused < Error; end

    # ca_file: the certificate of a GitLab server that has its own (CI_SERVER_TLS_CA_FILE).
    def initialize(token, project, api, ca_file: nil)
      raise Error, "CI_API_V4_URL is not set" unless api.to_s =~ %r{\Ahttps?://}
      raise Error, "CI_MERGE_REQUEST_PROJECT_ID is not set" unless project.to_s =~ /\A\d+\z/

      @token = token
      @project = project
      @api = api.to_s.chomp("/")
      @ca_file = ca_file.to_s.empty? || !File.file?(ca_file) ? nil : ca_file
    end

    # Updates the comment that starts with the marker, or adds it. Only a comment of the token's own user is touched:
    # a maintainer's token could change anyone's. create: false only updates. Returns :added, :updated or nil.
    def comment(number, marker, text, create: true)
      # A line that starts with a slash is a command to GitLab (/merge, /approve), run as the token's user.
      body = "#{marker}\n#{text}"[0, 65_000].gsub(%r{^([ \t]*)/}, '\1&#47;')
      if (mine = find_comment(number, marker))
        call(:put, "#{notes(number)}/#{mine['id']}", body: { body: body }) unless mine["body"].to_s.tr("\r", "").strip == body.strip
        :updated
      elsif create
        call(:post, notes(number), body: { body: body })
        :added
      end
    end

    def find_comment(number, marker)
      1.upto(PAGES) do |page|
        list = Array(call(:get, "#{notes(number)}?activity_filter=only_comments&sort=asc&per_page=100&page=#{page}"))
        mine = list.find { |c| c["body"].to_s.start_with?("#{marker}\n", "#{marker}\r\n") && (c["author"] || {})["id"] == me }
        return mine if mine
        return nil if list.size < 100
      end
      nil
    end

    private
      def me
        @me ||= call(:get, "user")["id"] || raise(Error, "GitLab did not say whose token it is")
      end

      def notes(number)
        "projects/#{@project}/merge_requests/#{number}/notes"
      end

      def call(verb, path, body: nil)
        uri = URI("#{@api}/#{path}")
        req = Net::HTTP.const_get(verb.to_s.capitalize).new(uri)
        req["PRIVATE-TOKEN"] = @token
        req["User-Agent"] = Http::USER_AGENT
        if body
          req["Content-Type"] = "application/json"
          req.body = JSON.generate(body)
        end
        options = { use_ssl: uri.scheme == "https", open_timeout: 15, read_timeout: 30 }
        options[:ca_file] = @ca_file if @ca_file
        res = Net::HTTP.start(uri.host, uri.port, options) { |http| http.request(req) }
        return JSON.parse(res.body) if res.code.start_with?("2")

        said = (JSON.parse(res.body).values_at("message", "error_description", "error").compact.first rescue nil).to_s[0, 150]
        said = said.sub(/\A#{res.code} /, "").sub(/[.\s]+\z/, "") # "403 Forbidden", "Token was revoked. ... user."
        raise (%w[401 403 404].include?(res.code) ? Refused : Error), "GitLab answered #{res.code} #{said}".strip
      rescue SocketError, SystemCallError, Timeout::Error, OpenSSL::SSL::SSLError, EOFError, JSON::ParserError => e
        raise Error, "GitLab could not be reached (#{e.class})"
      end
  end
end
