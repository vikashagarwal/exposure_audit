# frozen_string_literal: true

require "shellwords"

module ExposureAudit
  # How to make each "Fix first" upgrade: the command to run in the project, or the line to change by hand, and
  # what holds the package back when the project's own files do not allow the fixed version. Worked out from the
  # lockfiles alone; nothing is run and nothing is looked up.
  #
  #   [{ file: "Gemfile.lock", command: "bundle update rack --conservative", note: nil }, ...]
  module FixCommands
    module_function

    # Names and versions come from the scanned project's files: only plain ones are put into a command people copy.
    SAFE_NAME = %r{\A@?[A-Za-z0-9][\w.-]*(/[A-Za-z0-9][\w.-]*)?\z}
    SAFE_VERSION = /\A\d[0-9A-Za-z.+-]*\z/

    # row: a Remediation.plan row, with :places (one per file it is in) and :target.
    def for_row(row, manifests)
      return [] if row[:malicious] || row[:ecosystem] == "runtime"

      target = row[:target]
      row[:places].map do |place|
        manifest = manifests.find { |m| m.path == place[:lockfile] }
        command, note = target ? fix(row, place, manifest, target) : [place[:npm_audit_fix] ? in_dir(place[:lockfile], "npm audit fix") : nil, nil]
        command || note ? { file: place[:lockfile], command: command, note: note } : nil
      end.compact
    end

    def fix(row, place, manifest, target)
      name = row[:package]
      return [nil, nil] unless name =~ SAFE_NAME && target =~ SAFE_VERSION

      by_hand = by_hand(row, place, target)
      return [nil, by_hand] if by_hand

      kind = manifest && manifest.kind
      command, note =
        case kind
        when :gemfile_lock then gem_fix(manifest, name, row[:version], target, place)
        when :npm then npm_fix(manifest, name, row[:version], target, place)
        when :yarn, :pnpm, :bun then js_fix(kind, manifest, name, target, place)
        when :uv then ["uv lock --upgrade-package #{name}==#{target}", nil]
        when :poetry then ["poetry update #{name}", "If it stays below #{target}, raise its version in pyproject.toml first."]
        when :pipfile then ["pipenv upgrade '#{name}>=#{target}'", nil]
        when :requirements then [nil, "In #{place[:lockfile]}, change it to #{name}==#{target}."]
        end
      [command && in_dir(place[:lockfile], command), note]
    end

    # Copies and tags no package manager looks after.
    def by_hand(row, place, target)
      case place[:origin]
      when :vendored_js then "Replace the copied file with version #{target}."
      when :bundled_js then "Rebuild the bundle with version #{target}."
      when :cdn then "Change the version in the URL to #{target}, and its integrity hash if it has one."
      when :importmap then "Change its pin in #{place[:lockfile]} to version #{target}."
      when :asset_gem then "Update the gem that ships it to a release with version #{target}."
      when :vendored_gem then "Replace the copy with version #{target}."
      when :github_action
        "In #{place[:lockfile]}, use #{row[:package]}@v#{target}, or that release's commit with `# v#{target}` after it."
      end
    end

    # ------------------------------------------------------------------ Bundler

    # A gem locked to the same version as its parents (actionpack in rails) moves with them, so the command names
    # the gem on top. Whatever else does not allow the target is named instead of giving a command that cannot work.
    def gem_fix(manifest, name, current, target, place)
      return [nil, "It comes from a #{place[:note]} in the Gemfile: move that to a version with the fix."] if place[:note].to_s =~ /\A(git|path) source/

      rules = manifest.respond_to?(:gem_constraints) ? manifest.gem_constraints : {}
      gemfile = []
      held = []
      tops = []
      seen = {}
      queue = [name]
      until queue.empty?
        gem = queue.shift
        next if seen[gem]

        seen[gem] = true
        together = []
        Array(rules[gem]).each do |parent, version, req|
          next if allows_gem?(req, target)

          if parent.nil? then gemfile << [gem, req]
          elsif version == current && req == "= #{current}" then together << parent
          else held << "#{parent} #{version} (needs #{gem} #{req})"
          end
        end
        together.empty? ? tops << gem : queue.concat(together)
      end
      return [nil, "Held back by #{held.uniq.first(3).join(', ')}: update #{held.uniq.size == 1 ? 'that gem' : 'those'} first."] unless held.empty?

      tops = tops.select { |t| t =~ SAFE_NAME }
      return [nil, nil] if tops.empty?

      note = gemfile.map { |gem, req| "The Gemfile allows only #{gem} #{req}: change that to allow #{target} first." }.first
      ["bundle update #{tops.uniq.sort.join(' ')} --conservative", note]
    end

    def allows_gem?(req, version)
      return true if req.to_s.empty?

      v = Remediation.version(version)
      v.nil? || Gem::Requirement.new(req.split(",").map(&:strip)).satisfied_by?(v)
    rescue ArgumentError
      true
    end

    # ------------------------------------------------------------------ JavaScript

    def npm_fix(manifest, name, current, target, place)
      return ["npm install #{name}@#{target}", nil] if place[:direct]

      rules = manifest.respond_to?(:npm_constraints) ? Array(manifest.npm_constraints[name]) : []
      # Several versions of one package can be installed: only the parents that accept this one matter.
      held = rules.select { |_, _, range| NpmRange.allows?(range, current) != false && NpmRange.allows?(range, target) == false }
      return ["npm update #{name}", nil] if held.empty?

      who = held.map { |parent, version, range| "#{parent} #{version} (needs #{name} #{range})" }.uniq.first(3).join(", ")
      [nil, %(Held back by #{who}: update it, or add "overrides": { "#{name}": "#{target}" } to package.json and run npm install.)]
    end

    def js_fix(kind, manifest, name, target, place)
      berry = kind == :yarn && manifest.respond_to?(:berry) && manifest.berry
      if place[:direct]
        [{ yarn: "yarn #{berry ? 'up' : 'upgrade'} #{name}@#{target}", pnpm: "pnpm update #{'-r ' if manifest.respond_to?(:workspaces) && manifest.workspaces}#{name}@#{target}",
           bun: "bun add #{place[:dev] ? '--dev ' : ''}#{name}@#{target}" }[kind], nil]
      else
        where = { yarn: "\"resolutions\" in package.json", bun: "\"overrides\" in package.json",
                  pnpm: "overrides: in pnpm-workspace.yaml (\"pnpm\": { \"overrides\" } in package.json before pnpm 10)" }[kind]
        [nil, "Update the package that brings it in, or set it to #{target} under #{where} and install again."]
      end
    end

    # "services/api/Gemfile.lock" -> "cd services/api && bundle update ..."
    def in_dir(lockfile, command)
      dir = File.dirname(lockfile.to_s)
      dir == "." ? command : "cd #{Shellwords.escape(dir)} && #{command}"
    end
  end

  # Whether an npm version range allows a version: true, false, or nil when the range is not a plain one
  # (a URL, a tag, a workspace path).
  module NpmRange
    module_function

    PART = /\A(\^|~|>=|<=|>|<|=)?\s*v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(-[0-9A-Za-z.-]+)?(?:\+\S*)?\z/

    def allows?(range, version)
      v = version.to_s[/\A\d+\.\d+\.\d+/] or return nil
      v = v.split(".").map(&:to_i)
      text = range.to_s.strip
      return true if text.empty? || text == "*" || text == "latest"

      answers = text.split("||").map { |set| set_allows?(set.strip, v) }
      return true if answers.include?(true)

      answers.include?(nil) ? nil : false
    end

    # Whether a version is surely not in the range. allows? leaves out pre-release parts, so for 2.0.0-beta.1 and
    # `<2.0.0` or `<2.0.0-beta.3`, which name the same 2.0.0, its "no" proves nothing.
    def outside?(range, version)
      return false unless allows?(range, version) == false
      return true unless "#{version} #{range}" =~ /\d-[0-9A-Za-z]/

      mine = version[/\A\d+\.\d+\.\d+/]
      range.scan(/\d+(?:\.\d+){0,2}/).none? { |n| (n.split(".") + %w[0 0]).first(3).join(".") == mine }
    end

    def set_allows?(set, v)
      return true if set.empty? || set == "*"

      if set =~ /\A(\S+)\s+-\s+(\S+)\z/
        set = ">=#{Regexp.last_match(1)} <=#{Regexp.last_match(2)}"
      end
      parts = set.gsub(/(\^|~|>=|<=|>|<|=)\s+/, '\1').split(/\s+/).map { |p| part_allows?(p, v) }
      return nil if parts.include?(nil)

      parts.all?
    end

    def part_allows?(part, v)
      m = part.match(PART) or return nil
      op = m[1]
      given = [m[2], m[3], m[4]].take_while { |x| x && x =~ /\A\d/ }.map(&:to_i)
      return true if given.empty?

      low = given + [0] * (3 - given.size)
      # The first version after everything a partial version ("1.2") covers.
      after = given.size == 3 ? nil : bump(given, given.size - 1)
      case op
      when "^" then between?(v, low, bump(low, [low.index { |x| x > 0 } || given.size - 1, given.size - 1].min))
      when "~" then between?(v, low, bump(low, [given.size - 1, 1].min))
      when ">=" then (v <=> low) >= 0
      when ">" then after ? (v <=> after) >= 0 : (v <=> low) > 0
      when "<" then (v <=> low) < 0
      when "<=" then after ? (v <=> after) < 0 : (v <=> low) <= 0
      else after ? between?(v, low, after) : v == low
      end
    end

    def between?(v, low, high)
      (v <=> low) >= 0 && (v <=> high) < 0
    end

    def bump(parts, index)
      (0..2).map { |i| i < index ? parts[i].to_i : (i == index ? parts[i].to_i + 1 : 0) }
    end
  end
end
