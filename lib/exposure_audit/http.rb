# frozen_string_literal: true

require "net/http"
require "uri"
require "json"
require "fileutils"
require "digest"

module ExposureAudit
  # JSON over HTTPS with retries, plus a small on-disk cache (~/.cache/exposure_audit) so repeat runs
  # do not fetch the same advisory twice in a day. Only package names, versions and advisory ids are
  # ever sent; no code leaves the machine.
  module Http
    USER_AGENT = "exposure_audit/#{VERSION} (+https://rubygems.org/gems/exposure_audit)"
    CACHE_DIR = File.join(ENV["XDG_CACHE_HOME"] || (Gem.win_platform? && ENV["LOCALAPPDATA"]) || File.join(Dir.home, ".cache"),
                          "exposure_audit")

    module_function

    def get_json(url, headers: {}, cache_ttl: nil, tries: 4)
      if cache_ttl
        file = cache_file(url)
        return JSON.parse(File.read(file, encoding: "UTF-8")) if File.exist?(file) && Time.now - File.mtime(file) < cache_ttl
      end
      data = request(:get, url, nil, headers, tries)
      if cache_ttl && data
        FileUtils.mkdir_p(CACHE_DIR)
        File.binwrite(cache_file(url), JSON.generate(data))
      end
      data
    end

    def post_json(url, body, headers: {}, tries: 4)
      request(:post, url, JSON.generate(body), headers.merge("Content-Type" => "application/json"), tries)
    end

    def request(verb, url, body, headers, tries)
      uri = URI(url)
      attempt = 0
      begin
        attempt += 1
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = 15
        http.read_timeout = 90
        req = verb == :get ? Net::HTTP::Get.new(uri) : Net::HTTP::Post.new(uri)
        req["User-Agent"] = USER_AGENT
        req["Accept"] = "application/json"
        headers.each { |k, v| req[k] = v }
        req.body = body if body
        res = http.request(req)
        case res.code.to_i
        when 200 then JSON.parse(res.body)
        when 404 then nil
        when 403, 429, 500..599
          raise RetryableError, "HTTP #{res.code} from #{uri.host}"
        else
          raise Error, "HTTP #{res.code} from #{uri.host}: #{res.body.to_s[0, 200]}"
        end
      rescue RetryableError, Net::OpenTimeout, Net::ReadTimeout, Errno::ECONNRESET, Errno::ECONNREFUSED,
             SocketError, OpenSSL::SSL::SSLError, EOFError => e
        raise Error, "#{uri.host}: #{e.message}" if attempt >= tries

        sleep(retry_delay(uri, attempt))
        retry
      end
    end

    def retry_delay(uri, attempt)
      uri.host.include?("nvd.nist.gov") ? 7 * attempt : 2**attempt
    end

    def cache_file(url)
      File.join(CACHE_DIR, "#{Digest::SHA256.hexdigest(url)[0, 32]}.json")
    end

    class RetryableError < StandardError; end
  end
end
