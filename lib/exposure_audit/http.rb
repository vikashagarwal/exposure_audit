# frozen_string_literal: true

require "net/http"
require "uri"
require "json"
require "fileutils"
require "digest"
require "securerandom"
# Load SHA256 now: Digest loads it lazily, and several scan threads asking for it at once can fail with
# "Digest::Base cannot be directly inherited" (a Ruby race).
require "digest/sha2"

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
      kept = cache_ttl && cached(url, cache_ttl)
      return kept if kept

      data = request(:get, url, nil, headers, tries)
      store(cache_file(url), JSON.generate(data)) if cache_ttl && data
      data
    end

    # The answer kept under this key, or nil when there is none, it is too old or it cannot be read: a scan that was
    # stopped while writing leaves half a file.
    def cached(key, ttl)
      file = cache_file(key)
      JSON.parse(File.read(file, encoding: "UTF-8")) if File.exist?(file) && Time.now - File.mtime(file) < ttl
    rescue JSON::ParserError, SystemCallError
      nil
    end

    # Writes beside the file and renames, so that another scan never reads half of it. The name is random, as two
    # containers that share a cache can have the same process id. Not being able to keep it does not stop a scan.
    def store(file, bytes)
      part = "#{file}.#{SecureRandom.hex(4)}.part"
      FileUtils.mkdir_p(File.dirname(file))
      File.binwrite(part, bytes)
      File.rename(part, file)
    rescue SystemCallError
      FileUtils.rm_f(part)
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

    # Raw bytes (a .gem file), following up to 3 HTTPS redirects, never more than max_bytes. Nil on 404.
    # With a body it is a POST.
    def get_bytes(url, max_bytes:, tries: 3, body: nil, headers: {})
      4.times do
        result = fetch_bytes(url, max_bytes, tries, body, headers)
        return result unless result.is_a?(Array) # [:redirect, location]

        url = URI.join(url, result[1]).to_s
      end
      raise Error, "too many redirects from #{URI(url).host}"
    end

    def fetch_bytes(url, max_bytes, tries, body = nil, headers = {})
      uri = URI(url)
      raise Error, "refusing a non-HTTPS download: #{uri.host}" unless uri.scheme == "https"

      attempt = 0
      begin
        attempt += 1
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true
        http.open_timeout = 15
        http.read_timeout = 120
        req = body ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
        req["User-Agent"] = USER_AGENT
        headers.each { |k, v| req[k] = v }
        req.body = body if body
        out = nil
        name = File.basename(uri.path)
        http.request(req) do |res|
          case res.code.to_i
          when 200
            raise Error, "#{name} is over the #{max_bytes / 1_048_576} MB limit" if res["Content-Length"].to_i > max_bytes

            out = String.new(encoding: Encoding::BINARY)
            res.read_body do |chunk|
              out << chunk
              raise Error, "#{name} is over the #{max_bytes / 1_048_576} MB limit" if out.bytesize > max_bytes
            end
          when 301, 302, 303, 307, 308 then out = [:redirect, res["Location"].to_s]
          when 401, 404 then out = nil # github.com says 401 for a repository that is gone or private
          when 403, 429, 500..599 then raise RetryableError, "HTTP #{res.code} from #{uri.host}"
          else raise Error, "HTTP #{res.code} from #{uri.host}"
          end
        end
        out
      rescue RetryableError, Net::OpenTimeout, Net::ReadTimeout, Errno::ECONNRESET, Errno::ECONNREFUSED,
             SocketError, OpenSSL::SSL::SSLError, EOFError => e
        raise Error, "#{uri.host}: #{e.message}" if attempt >= tries

        sleep(2**attempt)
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
