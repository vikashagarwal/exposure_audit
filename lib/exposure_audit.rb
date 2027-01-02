# frozen_string_literal: true

# exposure_audit: lists the open vulnerabilities a project's packages, runtimes and code are exposed
# to, says for each whether the app really uses the vulnerable part, and writes a report.
module ExposureAudit
  class Error < StandardError; end

  # Runs on Ruby 2.3 and newer, so a few newer conveniences are written out here instead.
  module Compat
    module_function

    # A Struct built with keyword arguments (Struct's own keyword_init: needs Ruby 2.5).
    def kw_struct(*fields, &block)
      Struct.new(*fields) do
        define_method(:initialize) do |**kw|
          unknown = kw.keys - fields
          raise ArgumentError, "unknown keyword: #{unknown.join(', ')}" unless unknown.empty?

          super(*fields.map { |f| kw[f] })
        end
        class_eval(&block) if block
      end
    end

    # YAML.safe_load with dates and aliases allowed (keyword arguments arrived with Psych 3.1, Ruby 2.6).
    # Older Psych takes a positional list and would read the keywords as one, so ask the method what it takes.
    def yaml_load(text, classes = [])
      if YAML.method(:safe_load).parameters.any? { |_, name| name == :permitted_classes }
        YAML.safe_load(text, permitted_classes: classes, aliases: true)
      else
        YAML.safe_load(text, classes, [], true)
      end
    end

    # items.map(&block) on up to `threads` threads, results in the items' order. For network calls and
    # external commands, which wait rather than compute. The first error is raised after all threads end.
    def parallel_map(items, threads = 4)
      items = items.to_a
      return items.map { |x| yield x } if threads <= 1 || items.size <= 1

      results = Array.new(items.size)
      errors = []
      lock = Mutex.new
      index = -1
      workers = Array.new([threads, items.size].min) do
        Thread.new do
          Thread.current.report_on_exception = false if Thread.current.respond_to?(:report_on_exception=)
          loop do
            i = lock.synchronize { index += 1 }
            break if i >= items.size

            begin
              results[i] = yield items[i]
            rescue StandardError => e
              lock.synchronize { errors << [i, e] }
            end
          end
        end
      end
      workers.each(&:join)
      raise errors.min_by(&:first).last unless errors.empty?

      results
    end

    # ERB with "-" trim mode (keyword arguments arrived with Ruby 2.6; the positional form warns from 3.1).
    def erb(template)
      if ERB.instance_method(:initialize).parameters.assoc(:key)
        ERB.new(template, trim_mode: "-")
      else
        ERB.new(template, nil, "-")
      end
    end
  end
end

require_relative "exposure_audit/version"
require_relative "exposure_audit/package"
require_relative "exposure_audit/finding"
require_relative "exposure_audit/config"
require_relative "exposure_audit/source"
require_relative "exposure_audit/lockfiles"
require_relative "exposure_audit/vendored_js"
require_relative "exposure_audit/assets"
require_relative "exposure_audit/http"
require_relative "exposure_audit/cvss"
require_relative "exposure_audit/cvss4"
require_relative "exposure_audit/osv"
require_relative "exposure_audit/github_actions"
require_relative "exposure_audit/runtimes"
require_relative "exposure_audit/exploits"
require_relative "exposure_audit/python_modules"
require_relative "exposure_audit/advisory_names"
require_relative "exposure_audit/jruby"
require_relative "exposure_audit/exposure"
require_relative "exposure_audit/tools"
require_relative "exposure_audit/advisory_db"
require_relative "exposure_audit/history"
require_relative "exposure_audit/scanner"
require_relative "exposure_audit/cyclonedx"
require_relative "exposure_audit/remediation"
require_relative "exposure_audit/fix_commands"
require_relative "exposure_audit/npm_releases"
require_relative "exposure_audit/base_compare"
require_relative "exposure_audit/runtime_advisories"
require_relative "exposure_audit/gem_names"
require_relative "exposure_audit/release_source"
require_relative "exposure_audit/gem_diff"
require_relative "exposure_audit/npm_diff"
require_relative "exposure_audit/report"
require_relative "exposure_audit/schedule"
require_relative "exposure_audit/ci_setup"
require_relative "exposure_audit/cli"
require_relative "exposure_audit/railtie" if defined?(Rails::Railtie)
