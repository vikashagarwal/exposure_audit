# frozen_string_literal: true

module ExposureAudit
  # Gems such as Nokogiri and msgpack are two programs under one name: a C extension for standard Ruby and a Java one
  # for JRuby. Some advisories are about the Java one only, but OSV.dev lists them for the gem, whoever runs it.
  # Both questions are answered "no" when in doubt: a wrong "no" leaves a finding as it was, a wrong "yes" hides one.
  module JRuby
    OTHERS = "(?:C\\s?Ruby|MRI|TruffleRuby|standard Ruby)"
    # "JRuby: NONET is bypassed", "msgpack JRuby decoder - ...", "Denial of Service in Nokogiri on JRuby"
    TITLE = /\AJRuby(?::|\s+(?!and\b|or\b))|\bon JRuby\b|\bJRuby decoder\b/i.freeze
    # The title names another Ruby beside it: "on JRuby and TruffleRuby", "on CRuby and JRuby".
    TITLE_MORE = %r{\bJRuby\s*(?:,|/|&|and\b|or\b)|(?:,|/|&|\band|\bor)\s+(?:on\s+)?JRuby\b}i.freeze
    SAID = /\bonly (?:the )?JRuby(?: implementation| users?)? (?:is|are) (?:affected|vulnerable)|\b(?:only applies to|only affects|affects only) (?:the )?JRuby\b|\bon JRuby only\b|\b(?:does not apply to|not affect) CRuby\b/i.freeze
    # "CRuby is affected", "CRuby 3.1 and earlier, and JRuby, are affected", "JRuby is not affected"
    DENIED = /(?<!not )(?<!unlike )\b#{OTHERS}\b[^.;:]{0,40}\b(?:is|are)(?: also| both)? (?:affected|vulnerable)|\bJRuby\b[^.;:]{0,30}\b(?:is|are|was) (?:not|un)\s?affected|\bnot affected\b[^.]{0,120}\bJRuby\b|\b(?:both|all) (?:C\s?Ruby|MRI|JRuby|implementations|platforms)\b/i.freeze
    # Files that say which Ruby the project runs on, in production or in CI.
    SETUP_FILE = %r{(\A|/)(\.ruby-version|\.tool-versions|\.rvmrc|\.?mise\.toml|\.travis\.yml|\.gitlab-ci\.yml|(Docker|Container)file[^/]*|[^/]*\.dockerfile|(docker-)?compose[^/]*\.ya?ml)\z|(\A|/)\.(github/workflows|circleci|buildkite)/[^/]+\.ya?ml\z}i.freeze
    # Other people's code inside the project: a copied gem brings its own .travis.yml, which tests it on JRuby.
    NOT_THE_APP = %r{(\A|/)(vendor|node_modules|spec|test|tests|examples?)/}.freeze

    module_function

    # Is this advisory about the Java build of the gem only?
    def only?(finding)
      return false if finding.affects.any? { |a| a[:package].to_s =~ /\Ajruby/i } # a gem for JRuby: whoever has it runs JRuby

      titles = [finding.title, finding.summary].map { |t| plain(t) }.reject(&:empty?)
      text = plain("#{finding.summary}\n#{finding.details}")
      return false if text =~ DENIED

      text =~ SAID || titles.any? { |t| t =~ TITLE && t !~ TITLE_MORE } ? true : false
    end

    # Why the app does not run on JRuby, in words; nil when it does or when that is not known. Bundler adds the
    # platform it runs on to Gemfile.lock, so a lockfile that JRuby uses names java. A Gemfile that only mentions
    # jruby says nothing: Rails writes `platforms: %i[windows jruby]` into every one.
    # The block says whether a file of the project names JRuby: read only when the lockfile does not settle it.
    def not_used(platforms, lockfiles)
      return nil if lockfiles.empty? || lockfiles.any? { |l| Array(platforms[l]).empty? || platforms[l].any? { |p| p =~ /java|jruby/i } }
      return nil if yield

      "#{lockfiles.first} lists #{platforms[lockfiles.first].first(3).join(', ')}, not java"
    end

    def named_in_setup?(source)
      source.files.reject { |f| f =~ NOT_THE_APP }.any? do |f|
        (f =~ SETUP_FILE && source.read(f).to_s =~ /jruby/i) || (f =~ %r{(\A|/)Gemfile\z} && source.read(f).to_s =~ /^\s*ruby\b.*jruby/i)
      end
    end

    # Without Markdown's emphasis and line breaks: "the **JRuby**\nimplementation".
    def plain(text)
      text.to_s.gsub(/[*_`]/, "").gsub(/\s+/, " ").strip
    end
  end
end
