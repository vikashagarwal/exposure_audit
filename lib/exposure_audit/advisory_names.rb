# frozen_string_literal: true

module ExposureAudit
  # Reads the names of code in an advisory's text: `Foo::Bar`, `obj.method()`, `Foo::Bar#baz=`, `getSemanticHTML`.
  # Also tells which of them the advisory calls safe: "Parse it with `Foo.safe_parse`" under Workarounds (advised), or
  # "`Foo.fragment` isn't affected" (unaffected). An app that uses those does what the advisory asks for.
  module AdvisoryNames
    NAME = /\A[A-Za-z_$][\w$]*(?:(?:::|\.|#)[A-Za-z_$][\w$]*)*[!?=]?\z/.freeze
    # `Foo::Bar` without backticks, with the method if one follows: `Foo::Bar#baz=`, `Foo::Bar#[]=`.
    CONSTANT = /\b([A-Z][a-zA-Z0-9]+(?:::[A-Z][a-zA-Z0-9]+)+)(?!\w)([.#](?:[a-z_]\w*[!?=]?|\[\]=?))?/.freeze
    # A setting written with its value: `log_requests true`, `validate_entry_sizes = false`.
    SETTING = /\A([a-z]\w*_\w*)(?:\s*[=:]\s*|\s+)(true|false|nil)\z/.freeze
    REMEDY = /\A\W*(?:please\s+)?(?:set|turn|use|add|configure|disable|change)\b|\b(?:work-?arounds?|mitigat\w*|prevents?|protects?|avoids?|disabl\w+|fixe[sd]|safe)\b/i.freeze
    HEADING = /\A\s*(?:(\#{1,6})\s+(.+?)|\*\*([^*]+)\*\*:?)\s*\z/.freeze
    ADVICE = /\A\W*(?:(?:patch(?:es)?|fix(?:es)?|upgrades?)\s*(?:and|&|\/)\s*)?(?:work-?arounds?|mitigations?|recommend)/i.freeze
    CLEARED = /\A\W*(?:not affected|unaffected)/i.freeze
    UNAFFECTED = /\b(?:is|are)(?:n't|\s+not)\s+(?:affected|vulnerable|impacted)\b|\b(?:is|are|remains?|stays?)\s+unaffected\b/i.freeze
    # "Not affected in the confirmed case:" on a line of its own, about the list below it.
    CLEARED_LIST = /\A\W*(?:not affected|unaffected)\b[^`]*:\W*\z/i.freeze
    LIST_ITEM = /\A\s*(?:[-*+]|\d+\.)\s/.freeze
    # "Applications that always use `Foo.a` or `Foo.b`" (are not affected): these are the safe ones.
    USERS_OF = /\A\W*(?:applications?|apps?|users?|projects?|code)\s+(?:that|which|who)\s+(?:(?:always|already|exclusively|only|just)\s+)?use\b/i.freeze
    LIMITED = /\b(?:not|no|never|with|for|in|on|to|from|by|as long as)\b|n't\b/i.freeze
    CONDITION = /\b(if|unless|that|who|which|when|without|only|until|applications?|apps?|users?|versions?)\b/i.freeze
    # What advice tells to use: "Use `Foo.b`", "Parse it with `Foo.b`". Not "if you use `Foo.a`", nor "remove `Foo.a`".
    ADVISED = /(?:\A\W*(?:\d+\.\s*)?|[.;,:]\s+|\b(?:and|or|instead|please|can|should|must|to)\s+)(?:use|switch\s+to|prefer)\b|
               \b(?:parse|sanitize|load|read|escape|encode|decode|compare|serialize)\b[^`]{0,60}\b(?:with|using|via)\b/ix.freeze
    # What advice warns against, up to the next clause: "Don't call `Foo.load`", "Instead of `Foo.load`, ...".
    WARNED = /\b(?:avoid|don'?t|do not|never|disable|stop|remove|instead of|reject|rather than|without)\b(?:[^,;:]|,(?=\s*(?:and |or )?`))*/i.freeze

    module_function

      # In sample code only the class counts, not the methods called on it (`Foo::User.find`, `Foo::Bar.prepend(Fix)`).
      def names_in(text, code = false)
        ticked = text.scan(/`([^`\n]{3,80})`/).flatten.map { |t| t.strip.sub(/\(.*\)\z/, "") }
        # `Foo::Bar.new` in running text means the class.
        constants = text.scan(CONSTANT).map { |name, method| code || method == ".new" ? name : "#{name}#{method}" }
        (ticked + constants).uniq
      end

      # { all: every name, advised: only recommended, unaffected: called not affected }. A name in the title is neither.
      def read(title, details)
        titled = names_in(title.to_s)
        advised = []
        other = titled.dup
        unaffected = []
        all = titled.dup
        list = false
        passages(details.to_s).each do |advice, code, text|
          list = !code && (text =~ CLEARED_LIST || (list && text =~ LIST_ITEM)) ? true : false
          advice = :cleared if list
          names = names_in(text, code)
          all |= names
          clear = code ? [] : not_affected(text)
          use = if code then []
                elsif advice == :cleared || text =~ CLEARED then names - warned_in(text)
                elsif advice then names & (advised_in(text) - warned_in(text))
                else []
                end
          unaffected |= clear
          advised |= use
          other |= names - clear - use
        end
        { all: all, advised: advised - other, unaffected: unaffected - titled }
      end

      # The settings that turn the flaw on, with the values that do: { "log_requests" => ["true"] } for "with `log_requests true`".
      # Not those of a workaround ("Set `log_requests false`").
      def settings(details)
        out = {}
        passages(details.to_s).each do |advice, code, text|
          next if advice || code || text =~ CLEARED || text =~ REMEDY || text =~ UNAFFECTED

          text.scan(/`([^`\n]{3,80})`/).flatten.each { |t| (m = SETTING.match(t.strip)) && out[m[1]] = (out[m[1]] || []) | [m[2]] }
        end
        out
      end

      def advised_in(sentence)
        before, found, after = sentence.partition(ADVISED)
        return [] if found.empty? || (before.include?("`") && before =~ CONDITION)

        names_in(after)
      end

      def warned_in(sentence)
        names_in(sentence.scan(WARNED).join(" \n "))
      end

      # "`Foo::Bar` is not affected.", not "`Foo::Bar` is not affected if ..." or "Apps that skip `Foo::Bar` aren't affected."
      def not_affected(sentence)
        before, found, after = sentence.partition(UNAFFECTED)
        users = before[USERS_OF].to_s
        before = before[users.length..-1] unless users.empty? || before[users.length..-1] =~ LIMITED
        return [] if found.empty? || before =~ CONDITION || after =~ /\A\s*(if|when|unless|as long as|provided|before|until|in|with)\b/i

        names_in(before)
      end

      # [:advice or :cleared by the heading above, code block?, text], with prose cut into sentences and list items.
      def passages(details)
        out = []
        level = kind = nil
        code = false
        buffer = []
        flush = lambda do
          text = buffer.join("\n")
          buffer.clear
          (code ? [text] : sentences(text)).each { |t| out << [level && kind, code, t] }
        end
        details.each_line do |line|
          if line =~ /\A\s*(```|~~~)/
            flush.call
            code = !code
          elsif !code && (m = HEADING.match(line))
            flush.call
            depth = m[1] ? m[1].size : 7
            title = m[2] || m[3]
            if title =~ ADVICE || title =~ CLEARED
              kind = title =~ CLEARED ? :cleared : :advice
              level = [level, depth].compact.min
            elsif level && depth <= level then level = nil
            end
            buffer << title
            flush.call
          else
            buffer << line.chomp
          end
        end
        flush.call
        out
      end

      def sentences(text)
        text.gsub(/\n\s*(?=(?:[-*+]|\d+\.)\s)/, "\n\n").split(/\n\s*\n|(?<=[.!?])\s+(?=[A-Z`"(])/)
            .map { |s| s.gsub(/\s+/, " ").strip }.reject(&:empty?)
      end
  end
end
