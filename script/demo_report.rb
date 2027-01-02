# frozen_string_literal: true

# Builds the public demo report: writes a small made-up Rails shop with old packages in it, scans it with this
# copy of exposure_audit, and leaves the report in OUT.
#
#   ruby script/demo_report.rb OUT [APP_DIR]
#
# Needs git, bundler and npm (lockfiles are resolved, nothing is installed or run). The app is written from this
# file, not kept in the repository, so that scanners do not report its old packages as this project's own.

require "fileutils"
require "tmpdir"

out = File.expand_path(ARGV[0] || abort("usage: ruby script/demo_report.rb OUT [APP_DIR]"))
app = File.expand_path(ARGV[1] || File.join(Dir.mktmpdir, "bookshop"))
abort "#{app} is not empty" if Dir.exist?(app) && !(Dir.entries(app) - %w[. ..]).empty?

FILES = {
  "README.md" => "# Bookshop\n\nA made-up shop for the exposure_audit demo report. Its old packages are there on purpose.\n",
  ".ruby-version" => "3.4.13\n",
  ".node-version" => "24.24.0\n",
  "config.ru" => "require_relative \"config/environment\"\nrun Rails.application\n",
  "config/application.rb" => <<-RUBY,
require_relative "boot"
require "rails/all"

Bundler.require(*Rails.groups)

module Bookshop
  class Application < Rails::Application
    config.load_defaults 8.1
  end
end
  RUBY
  "config/routes.rb" => <<-RUBY,
Rails.application.routes.draw do
  root "books#index"
  resources :books, only: %i[index show]
  resources :imports, only: :create
end
  RUBY
  "app/controllers/application_controller.rb" => "class ApplicationController < ActionController::Base\nend\n",
  "app/controllers/books_controller.rb" => <<-RUBY,
class BooksController < ApplicationController
  def index
    @books = Book.where("title LIKE '%\#{params[:q]}%'").limit(50)
  end

  def show
    @book = Book.find(params[:id])
  end
end
  RUBY
  "app/controllers/imports_controller.rb" => <<-RUBY,
class ImportsController < ApplicationController
  # Publishers send their catalogue as XML.
  def create
    catalogue = Nokogiri::XML(params[:file].read)
    catalogue.xpath("//book").each { |node| Book.create!(title: node["title"], price: node["price"]) }
    redirect_to books_path
  end
end
  RUBY
  "app/models/application_record.rb" => "class ApplicationRecord < ActiveRecord::Base\n  primary_abstract_class\nend\n",
  "app/models/book.rb" => "class Book < ApplicationRecord\n  validates :title, presence: true\nend\n",
  "app/helpers/books_helper.rb" => <<-RUBY,
module BooksHelper
  # Readers write reviews in Markdown.
  def markdown(text)
    html = Redcarpet::Render::HTML.new(escape_html: true)
    sanitize Redcarpet::Markdown.new(html, quote: true).render(text)
  end
end
  RUBY
  "app/views/books/index.html.erb" => <<-ERB,
<h1>Books</h1>
<%= form_with url: books_path, method: :get do |f| %>
  <%= f.search_field :q %>
<% end %>
<ul id="books"><% @books.each do |book| %><li><%= link_to book.title, book %></li><% end %></ul>
  ERB
  "app/views/books/show.html.erb" => "<h1><%= @book.title %></h1>\n<p><%= number_to_currency(@book.price) %></p>\n<%= markdown(@book.review) %>\n",
  "app/views/layouts/application.html.erb" => <<-ERB,
<!DOCTYPE html>
<html>
  <head>
    <title>Bookshop</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/css/bootstrap.min.css">
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/js/bootstrap.min.js"></script>
    <script src="/javascripts/jquery-3.4.1.min.js"></script>
    <%= javascript_include_tag "application", defer: true %>
  </head>
  <body><%= yield %></body>
</html>
  ERB
  "app/javascript/application.js" => <<-JS,
import axios from "axios"

export function search(q) {
  return axios.get("/books.json", { params: { q } }).then(({ data }) => {
    $("#books").html(data.map((book) => `<li>${book.title}</li>`).join(""))
  })
}
  JS
  # Stand-ins: only the version banner, which is how copied libraries are recognised.
  "public/javascripts/jquery-3.4.1.min.js" => "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n",
  "public/old/moment.js" => "//! moment.js\n//! version : 2.18.1\n//! authors : Tim Wood, Iskren Chernev, Moment.js contributors\n//! license : MIT\n//! momentjs.com\n",
  "services/recommend/requirements.txt" => "PyYAML==5.3.1\nrequests==2.32.3\n",
  "services/recommend/recommend.py" => <<-PY,
import requests
import yaml


def settings(text):
    return yaml.full_load(text)


def similar(book_id):
    return requests.get(f"http://search:9200/similar/{book_id}", timeout=5).json()
  PY
  "docker-compose.yml" => "services:\n  db:\n    image: postgres:13\n  cache:\n    image: redis:7.2.4\n",
  ".github/workflows/ci.yml" => <<-YAML,
name: ci
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tj-actions/changed-files@d6e91a2266cdb9d62096cebf1e8546899c6aa18f # v45.0.6
      - uses: actions/upload-artifact@v4.6.2
      - run: bin/rails test
  YAML
  "package.json" => <<-JSON,
{
  "name": "bookshop",
  "private": true,
  "dependencies": { "axios": "1.20.0" },
  "devDependencies": { "webpack-dev-server": "5.2.5" }
}
  JSON
  "Gemfile" => <<-RUBY,
source "https://rubygems.org"

gem "rails", "~> 8.1.0"
gem "pg"
gem "puma", "8.1.4"
gem "devise", "5.0.3"
gem "faraday", "2.14.2"
gem "nokogiri", "1.19.4"
gem "rack", "3.2.8"
gem "redcarpet", "3.5.0"

group :development, :test do
  gem "rubocop-rails-omakase", require: false
  gem "webrick", "1.8.1"
end
  RUBY
  ".exposure_audit.yml" => <<-YAML
# The team's decisions, kept with the code.
ignore:
  - id: CVE-2024-47220
    reason: "webrick only serves the docs on a developer's own machine"
    until: 2027-06-30
  YAML
}.freeze

def sh(*cmd)
  system(*cmd) || abort("failed: #{cmd.join(' ')}")
end

def scan(app, out)
  lib = File.expand_path("../lib", __dir__)
  system("ruby", "-I#{lib}", File.expand_path("../exe/exposure_audit", __dir__), "scan", app, "-o", out)
end

FILES.each do |name, body|
  FileUtils.mkdir_p(File.dirname(File.join(app, name)))
  File.write(File.join(app, name), body)
end

Dir.chdir(app) do
  sh "git", "init", "-q", "-b", "main"
  sh "git", "config", "user.name", "Demo"
  sh "git", "config", "user.email", "demo@example.com"
  sh "bundle", "lock"
  sh "npm", "install", "--package-lock-only", "--no-audit", "--no-fund", "--loglevel=error"
  sh "git", "add", "-A"
  sh "git", "commit", "-q", "-m", "Bookshop"
end
scan(app, out) # last week's run, so that the next one can say what is new and what was fixed

# Today's change, not committed yet: two gem updates (one fixes its advisories), an old lodash, an npm package that
# runs a script when it is installed, and a new gem whose name nobody has registered.
def edit(app, name, from, to)
  file = File.join(app, name)
  text = File.read(file)
  abort "#{name} has no #{from}" unless text.include?(from)
  File.write(file, text.sub(from) { to })
end

edit(app, "Gemfile", '"nokogiri", "1.19.4"', '"nokogiri", "1.19.7"')
edit(app, "Gemfile", '"puma", "8.1.4"', '"puma", "8.2.0"')
edit(app, "package.json", '"axios": "1.20.0"', '"axios": "1.20.0", "core-js": "3.38.1", "lodash": "4.17.20"')
edit(app, "app/javascript/application.js", "import axios from \"axios\"\n",
     "import _ from \"lodash\"\nimport axios from \"axios\"\n\nconst row = _.template(\"<li><%- title %></li>\")\n")
edit(app, "app/javascript/application.js", "(book) => `<li>${book.title}</li>`", "row")
Dir.chdir(app) do
  sh "bundle", "lock"
  sh "npm", "install", "--package-lock-only", "--no-audit", "--no-fund", "--loglevel=error"
end
edit(app, "Gemfile", "group :development, :test do", "gem \"rails-bookshop-invoice-pdf\"\n\ngroup :development, :test do")
scan(app, out)

# Say on the page itself that the app is made up, and how to get the same report for a real one.
page = File.join(out, "index.html")
html = File.read(page, encoding: "UTF-8")
strip = <<-HTML
<div style="background:#1F5FBF;color:#fff;padding:9px 24px;text-align:center;font-size:13px">
  <strong>Demo report.</strong> Bookshop is a made-up Rails app with old packages in it on purpose.
  For your own app: <code style="color:#fff">gem install exposure_audit</code>, then <code style="color:#fff">exposure_audit scan</code> ·
  <a style="color:#fff;text-decoration:underline" href="https://github.com/vikashagarwal/exposure_audit">Source and docs on GitHub</a>
</div>
HTML
abort "the report has no page header to put the demo note above" unless html.include?("<header class=\"top\">")
File.write(page, html.sub("<header class=\"top\">") { "#{strip}<header class=\"top\">" })
puts "Demo report: #{page}"
