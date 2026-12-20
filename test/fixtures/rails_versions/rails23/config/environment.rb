# Be sure to restart your server when you modify this file

RAILS_GEM_VERSION = '2.3.18' unless defined? RAILS_GEM_VERSION

require File.join(File.dirname(__FILE__), 'boot')

Rails::Initializer.run do |config|
  config.gem "will_paginate", :version => "2.3.16"
  config.gem "nokogiri", :version => ">= 1.4.0"
  config.gem "hpricot", :version => "= 0.8.6", :lib => false
  config.time_zone = 'UTC'
end
