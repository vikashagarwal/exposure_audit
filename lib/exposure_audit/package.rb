# frozen_string_literal: true

module ExposureAudit
  # One installed package as a lockfile (or a vendored file) records it.
  #   ecosystem  "RubyGems", "npm" or "PyPI" (OSV's names)
  #   lockfile   the file it came from, relative to the project root
  #   direct     declared by the project itself (Gemfile / package.json / requirements), not pulled in
  #   dev        only in development / test groups or devDependencies (nil = unknown)
  #   parents    names of the packages that depend on it, in the same lockfile
  #   origin     :lockfile, :vendored_gem or :vendored_js
  #   integrity  the lockfile's checksum, as written there ("sha512-<base64>", "sha256=<hex>"); only the SBOM uses it
  #   hosts      the gem servers its Gemfile.lock section names, or where an npm lockfile says it was taken from (hosts
  #              only, no URLs); only GemDiff and NpmDiff use it
  Package = Compat.kw_struct(:name, :version, :ecosystem, :lockfile, :direct, :dev, :parents, :origin, :note,
                             :integrity, :hosts) do
    def key
      "#{ecosystem}|#{name}|#{version}"
    end

    def to_h
      h = super.merge(parents: Array(parents).first(10))
      h.delete(:integrity)
      h.delete(:hosts)
      h
    end
  end

  # A lockfile or other source of packages that was read, with what it held.
  Manifest = Compat.kw_struct(:path, :kind, :packages, :unpinned, :error) do
    def to_h
      { path: path, kind: kind, packages: Array(packages).size, unpinned: Array(unpinned), error: error }
    end
  end
end
