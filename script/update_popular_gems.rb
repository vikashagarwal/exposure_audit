# frozen_string_literal: true

# Refreshes lib/exposure_audit/popular_gems.txt: the most downloaded gem names, which the gem update review
# compares newly added names with. Run before a release: ruby script/update_popular_gems.rb [pages]
# One request a second, 20 names a page, from bestgems.org (rubygems.org has no ranking API).
require "net/http"
require "uri"

pages = (ARGV[0] || 100).to_i
names = []
(1..pages).each do |page|
  res = Net::HTTP.get_response(URI("https://bestgems.org/total?page=#{page}"))
  abort "page #{page}: HTTP #{res.code}" unless res.code == "200"
  found = res.body.scan(%r{href="/gems/([A-Za-z0-9._-]+)"}).flatten.uniq
  abort "page #{page}: no gem names found (the page layout changed?)" if found.empty?
  names.concat(found)
  sleep 1
end
file = File.expand_path("../lib/exposure_audit/popular_gems.txt", __dir__)
header = "# The most downloaded gems on rubygems.org, by name. Made by script/update_popular_gems.rb.\n"
File.binwrite(file, header + names.uniq.sort.join("\n") + "\n")
puts "#{names.uniq.size} names written"
