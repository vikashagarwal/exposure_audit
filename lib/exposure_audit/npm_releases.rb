# frozen_string_literal: true

module ExposureAudit
  # Is the npm version that Fix first would suggest one that npm marks as deprecated, and which one to take instead?
  # The lowest fixed version can be a bad release: lodash 4.18.0 is, and 4.18.1 repairs it. What the deprecation
  # text itself recommends is not followed: for lodash 4.18.0 that is 4.17.21, which still has open advisories.
  # One small request for each suggested version, and the package's list of versions only when it is deprecated.
  module NpmReleases
    URL = "https://registry.npmjs.org/%s"
    # The short form of a package's list: every version, without its readme and history.
    SHORT = { "Accept" => "application/vnd.npm.install-v1+json" }.freeze
    TTL = 86_400
    THREADS = 4

    module_function

    # { ["lodash", "4.17.20", "4.18.0"] => "4.18.1" } (package, installed, suggested => better) for deprecated
    # suggestions only; the better one is nil when there is no better one to take.
    # Without an answer from the registry the suggestions stay as they are, and a note in the result says so.
    def check(result, log: nil)
      rows = Remediation.plan(result).select { |r| r[:ecosystem] == "npm" && askable?(r) }
      return {} if rows.empty?

      log&.call("npm registry: is any of the #{rows.size} suggested version#{rows.size == 1 ? '' : 's'} deprecated?")
      failed = nil
      found = Compat.parallel_map(rows, THREADS) do |r|
        next if failed

        begin
          [[r[:package], r[:version], r[:target]], better(r)] if deprecated?(version_data(r[:package], r[:target]))
        rescue StandardError => e
          failed = e
          nil
        end
      end
      if failed
        result.notes << "The npm registry did not answer (#{failed.message[0, 120]}), so a version in Fix first may be one that npm marks as deprecated."
      end
      found.compact.to_h
    end

    def askable?(row)
      !row[:malicious] && row[:package] =~ FixCommands::SAFE_NAME && row[:target] =~ FixCommands::SAFE_VERSION && Remediation.version(row[:target])
    end

    def version_data(name, version)
      Http.get_json("#{address(name)}/#{version}", cache_ttl: TTL, tries: 2)
    end

    # The next version of the same major that is not deprecated. It is never below another fix the advisories list for
    # that major: with fixes in 1.2.3 and 1.3.4, version 1.3.0 is higher than 1.2.3 and still vulnerable.
    def better(row)
      major = major_of(row[:target])
      floor = row[:listed].select { |v| major_of(v) == major }.map { |v| Remediation.version(v) }.compact.max
      versions = (Http.get_json(address(row[:package]), headers: SHORT, cache_ttl: TTL, tries: 2) || {})["versions"] || {}
      good = versions.reject { |v, data| deprecated?(data) || v !~ /\A\d+\.\d+\.\d+\z/ || major_of(v) != major }.keys
      good.select { |v| Remediation.version(v) >= floor && v != row[:target] }.min_by { |v| Remediation.version(v) }
    end

    # npm keeps the text given to `npm deprecate`; an empty one takes the mark off again.
    def deprecated?(data)
      text = data && data["deprecated"]
      text && text != "" ? true : false
    end

    def address(name)
      format(URL, name.sub("/", "%2F"))
    end

    def major_of(version)
      version.to_s[/\Av?(\d+)/, 1]
    end
  end
end
