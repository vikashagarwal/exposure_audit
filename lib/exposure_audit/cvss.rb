# frozen_string_literal: true

module ExposureAudit
  # CVSS 3.0 / 3.1 base score from a vector string, for advisories that give a vector but no rating.
  module Cvss
    W = {
      "AV" => { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2 },
      "AC" => { "L" => 0.77, "H" => 0.44 },
      "UI" => { "N" => 0.85, "R" => 0.62 },
      "C" => { "H" => 0.56, "L" => 0.22, "N" => 0.0 },
      "I" => { "H" => 0.56, "L" => 0.22, "N" => 0.0 },
      "A" => { "H" => 0.56, "L" => 0.22, "N" => 0.0 }
    }.freeze
    PR = { "U" => { "N" => 0.85, "L" => 0.62, "H" => 0.27 }, "C" => { "N" => 0.85, "L" => 0.68, "H" => 0.5 } }.freeze

    module_function

    def score(vector)
      return nil unless vector.to_s.start_with?("CVSS:3")

      m = vector.split("/").drop(1).map { |p| p.split(":", 2) }.to_h
      return nil unless %w[AV AC PR UI S C I A].all? { |k| m[k] }

      changed = m["S"] == "C"
      iss = 1 - ((1 - W["C"][m["C"]]) * (1 - W["I"][m["I"]]) * (1 - W["A"][m["A"]]))
      impact = changed ? 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02)**15) : 6.42 * iss
      exploit = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[m["S"]][m["PR"]] * W["UI"][m["UI"]]
      return 0.0 if impact <= 0

      roundup(changed ? [1.08 * (impact + exploit), 10].min : [impact + exploit, 10].min)
    rescue NoMethodError
      nil
    end

    def rating(score)
      return nil if score.nil?

      if score >= 9.0 then "CRITICAL"
      elsif score >= 7.0 then "HIGH"
      elsif score >= 4.0 then "MODERATE"
      elsif score > 0 then "LOW"
      else "NONE"
      end
    end

    # CVSS 3.1 Roundup: smallest number with one decimal that is >= the input.
    def roundup(value)
      int = (value * 100_000).round
      (int % 10_000).zero? ? int / 100_000.0 : ((int / 10_000).floor + 1) / 10.0
    end
  end
end
