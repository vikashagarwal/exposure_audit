# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# Which names an advisory gives to the vulnerable code, and which lines of the app use it.
class AdvisoryNamesTest < Minitest::Test
  def assess(details, code, gem: "imgkit", title: "", path: "app/models/photo.rb")
    Dir.mktmpdir do |dir|
      lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    #{gem} (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  #{gem}\n\nBUNDLED WITH\n   2.1.4\n"
      { "Gemfile" => "source 'https://rubygems.org'\ngem '#{gem}'\n", "Gemfile.lock" => lock, path => code,
        "config/application.rb" => "require 'rails/all'\nBundler.require(*Rails.groups)\n" }.each do |name, body|
        FileUtils.mkdir_p(File.dirname(File.join(dir, name)))
        File.write(File.join(dir, name), body)
      end
      src = ExposureAudit::Source.new(dir)
      manifest = ExposureAudit::Lockfiles.parse_gemfile_lock(src.read("Gemfile.lock"), "Gemfile.lock", src)
      p = manifest.packages.first
      f = ExposureAudit::Finding.new(id: "GHSA-n", kind: :package, severity: "HIGH", summary: title, details: details,
                                     affects: [{ package: p.name, version: p.version, ecosystem: "RubyGems", lockfile: p.lockfile,
                                                 origin: p.origin, direct: p.direct, dev: p.dev, note: p.note, parents: p.parents, fixed_in: [] }])
      ExposureAudit::Exposure.new(src, [manifest]).assess(f)
    end
  end

  def assert_used(details, code, **opts)
    v = assess(details, code, **opts)
    assert_match(/the app's own code uses/, v[:reason])
    v
  end

  def refute_used(details, code, **opts)
    v = assess(details, code, **opts)
    refute_match(/the app's own code uses/, v[:reason])
    v
  end

  SETTER = "### Impact\n\n`Imgkit::URI#origin=` takes the host from the userinfo. Applications that don't pass untrusted values to\n" \
           "`origin=` are unaffected.\n\n### Workarounds\n\n- Don't pass untrusted values to `origin=`. Parse them with\n" \
           "  `Imgkit::URI.parse` or `Imgkit::URI.heuristic_parse` instead.\n"

  def test_the_method_an_advisory_recommends_is_not_the_vulnerable_one
    v = refute_used(SETTER, "uri = Imgkit::URI.heuristic_parse(url)\n")
    assert_equal ["Likely", ["Imgkit::URI#origin="]], [v[:verdict], v[:named]], v[:reason]
    assert_used(SETTER, "uri = Imgkit::URI.parse(url)\nuri.origin = params[:origin]\n")
    assert_used(SETTER, "uri = Imgkit::URI.parse(url)\nuri.origin ||= params[:origin]\n")
    assert_used("`Imgkit::I18n.locale=` loads any file.", "::Imgkit::I18n.locale = params[:locale]\n")
    refute_used("`Imgkit::I18n.locale=` loads any file.", "I18n.locale = params[:locale]\nputs Imgkit::I18n.locale\n")
    refute_used(SETTER, "uri = Imgkit::URI.parse(url)\nputs uri.origin\nputs x if uri.origin == y\n")
  end

  BANG = "### Summary\n\n`Imgkit#node!` and `Imgkit.node!` can leave unsanitized HTML. Sanitizing an HTML string with\n" \
         "`Imgkit.fragment` or `Imgkit.document`\nisn't affected.\n\n**Not affected:**\n\n- Applications that only use " \
         "`Imgkit#document`, and\n  don't call `node!` from custom transformers.\n\n### Workarounds\n\n- Instead of calling `node!` on " \
         "an element, serialize it and use `Imgkit.fragment`.\n"

  def test_a_method_the_advisory_says_is_not_affected
    v = refute_used(BANG, "html = Imgkit.fragment(html)\n")
    assert_equal ["Imgkit#node!", "Imgkit.node!"], v[:named], v[:reason]
    assert_used(BANG, "Imgkit.node!(element)\n")
    assert_used(BANG, "cleaner = Imgkit.new\ncleaner.node!(element)\n")
    refute_used(BANG, "cleaner.node!(element)\n", path: "app/models/other.rb")
  end

  def test_safe_names
    safe = ->(text, title = "") { (r = ExposureAudit::AdvisoryNames.read(title, text)) && r[:advised] + r[:unaffected] }
    assert_equal ["Foo::Vips"], safe.("`Foo::Magick` runs commands. `Foo::Vips` is not affected.")
    assert_equal ["Foo::Helpers.clean"], safe.("`Foo.fragment` is affected.\n\nNot affected: the old API (including `Foo::Helpers.clean`).")
    assert_empty safe.("`Foo::Vips` is not affected if `Foo::Magick` is off."), "true only on a condition"
    assert_empty safe.("Applications that don't call `Foo.load` are not affected.")
    assert_empty safe.("`Foo.load` is not affected.", "Code execution in Foo.load and `Foo.load`"), "the title names what is vulnerable"
    assert_equal ["Foo.safe_load"], safe.("`Foo.load` runs code.\n\n## Workarounds\nUse `Foo.safe_load`. Avoid `Foo.restore`, and `Foo.load`.\n")
    assert_empty safe.("## Workaround\n\n```ruby\nFoo::Magick.source(file)\n# Workaround\n```\n\n## Details\n`Foo.load` runs code.\n"), "example code is not advice"
    assert_empty safe.("## Workarounds\nRemove `Foo::Previewer` from the list. If you use `Foo.load`, check the input of `Foo.load`.\n")
    assert_equal ["Foo.b"], safe.("## Patches and workarounds\nUse `Foo.b`.\n### Example\nParse it with `Foo.b`.\n## Details\n`Foo.a` runs code.\n")
  end

  def test_what_is_left_when_every_name_is_advice_or_sample_code
    named = lambda do |text|
      f = ExposureAudit::Finding.new(id: "x", kind: :package, severity: "HIGH", summary: "", details: text, affects: [{ package: "imgkit", ecosystem: "RubyGems", lockfile: "Gemfile.lock" }])
      Dir.mktmpdir { |dir| ExposureAudit::Exposure.new(ExposureAudit::Source.new(dir), []).named_symbols(f) }
    end
    assert_equal ["Imgkit.load"], named.("Long input hangs.\n\n### Workarounds\n\nUse `Imgkit.load` with a `limit`.\n")
    assert_equal ["Imgkit::Parser"], named.("Long input hangs.\n\n```ruby\nImgkit::Parser.prepend(Fix)\nImgkit::Parser.new(x)\n```\n")
    assert_equal ["Imgkit::NodeSet"], named.("`Imgkit::NodeSet#[]` reads out of bounds."), "an operator is all there is"
    assert_equal ["Imgkit::NodeSet"], named.("`Imgkit::NodeSet#[]` reads out of bounds. Check `node_set.length` first.")
    assert_equal ["image_tag"], named.("`Symbol#blank?` is false for a space, so `image_tag` passes it on."), "Ruby's own method decides nothing"
    assert_empty named.("`Imgkit::Next` is not affected.")
    assert_equal ["resize_all"], named.("`Object.prototype.resize_all` replaces `resize_all`.")
    assert_equal ["Imgkit::REDIRECT_CODES"], named.("A redirect to `Imgkit::REDIRECT_CODES`.")
    assert_empty named.("A redirect to Imgkit::REDIRECT_CODES."), "never half a name"
  end

  def test_an_operator_method_says_the_class_alone_is_not_enough
    text = "Memory is freed when replacing a value with `Imgkit::XML::Node#[]=` or `Imgkit::XML::Node#lang=`."
    refute_used(text, "node = Imgkit::XML::Node.new('p', doc)\n")
    assert_used(text, "node = Imgkit::XML::Node.new('p', doc)\nnode.lang = 'en'\n")
  end

  def test_a_method_named_without_backticks
    text = "Imgkit::Utilities.q_value_decode decoded only the first word."
    refute_used(text, "Imgkit::Utilities.to_lf(body)\n")
    assert_used(text, "Imgkit::Utilities.q_value_decode(name)\n")
    assert_used("A crafted file hangs Imgkit::Reader.new.", "Imgkit::Reader.open(path)\n")
  end

  def test_a_line_that_only_mentions_the_class
    text = "Path traversal in `Imgkit::Sendfile`."
    ["config.middleware.insert_before Imgkit::Sendfile, Mine", "config.middleware.insert_after(::Imgkit::Sendfile, Mine)",
     "raise unless file.is_a?(Imgkit::Sendfile)", "when Hash, Imgkit::Sendfile", "x if defined?(Imgkit::Sendfile)", "Imgkit::Sendfile.prepend(MyPatch)",
     "  Imgkit::Sendfile, Imgkit::Other,"].each { |line| refute_used(text, "#{line}\n") }
    ["config.middleware.use Imgkit::Sendfile", "config.middleware.insert_before Mine, Imgkit::Sendfile", "class Mine < Imgkit::Sendfile",
     "Imgkit::Sendfile.new(app)", "file.is_a?(Imgkit::Sendfile) ? file : Imgkit::Sendfile.new(file)", "  Imgkit::Sendfile",
     "when 1 then Imgkit::Sendfile.new"].each { |line| assert_used(text, "#{line}\n") }
  end

  def test_the_same_word_for_something_else
    text = "`FailureApp#redirect_url` trusts the referrer, as `Imgkit::Template#match` does."
    file = "class A < Imgkit::Base\n"
    refute_used(text, "#{file}  go \"/edit?config=1&redirect_url=&token=1\"\n  log(response.redirect_url)\n  ok = path.match?(Imgkit::Template)\nend\n")
    assert_used(text, "#{file}  log(failure.redirect_url)\nend\n")
    assert_used(text, "#{file}  Imgkit::Template.new(x).match(uri)\nend\n")
    assert_used(text, "#{file}  Imgkit::Template; list.map(&:redirect_url)\nend\n")
  end

  def test_a_constructor_that_sets_the_same_thing
    text = "`Imgkit::URI#user=` and the matching `Imgkit::URI.new` options store the value as given."
    assert_used(text, "x = Imgkit::URI.new(user: params[:user])\n")
    refute_used(text, "x = Imgkit::URI.parse(params[:url])\n")
    refute_used("`Imgkit::URI#to_s` is wrong after `Imgkit::URI.new`.", "x = Imgkit::URI.new(user: y)\n")
  end

  def test_a_common_method_counts_only_on_the_right_object
    text = "`Imgkit::URI#user=` and `Imgkit::Entry#extract` are not checked, nor is `Entry#get_input_stream`."
    file = "u = Imgkit::URI.parse(x)\n"
    refute_used(text, "#{file}article.user = User.first\n")
    ["u.user = params[:user]", "uri.user = x", "@base_uri.user ||= x", "Imgkit::URI.parse(x).user = y", "Imgkit::URI.open(x) { |link| link }\nlink.user = x"]
      .each { |line| assert_used(text, "#{file}#{line}\n") }
    refute_used(text, "Imgkit::Entry\narchive.extract(path)\n")
    assert_used(text, "Imgkit::Entry\nentry.extract(path)\n")
    assert_used(text, "list.each { |x| x.get_input_stream }\nImgkit.open(y)\n")
    refute_used("`URI#join` leaks the password.", "x = URI.parse(y)\n[a, b].join('-')\n", gem: "uri")
  end

  # rubyzip's advisories say `Zip::File` and `Entry#get_input_stream`; the app's file says Zip, never Rubyzip.
  def test_the_library_under_the_name_its_advisory_uses
    text = "`Kit::File#read` and `Entry#get_input_stream` ignore the size."
    assert_used(text, "Kit::File.open(x) { |zip| zip.each { |e| e.get_input_stream } }\n")
    refute_used(text, "x.each { |e| e.get_input_stream }\n")
    chain = "`Kit::File` and `Entry#get_input_stream.read` ignore the size."
    refute_used(chain.sub("`Kit::File` and ", ""), "Imgkit.new\nx = tempfile.read\n")
    assert_used(chain, "Kit.new\nx = entry.get_input_stream.read\n")
  end

  def test_settings_for_development_and_test_only
    text = "Path traversal in `Imgkit::Sendfile`."
    refute_used(text, "config.middleware.use Imgkit::Sendfile\n", path: "config/environments/development.rb")
    assert_used(text, "config.middleware.use Imgkit::Sendfile\n", path: "config/environments/production.rb")
  end

  def test_words_every_app_has
    text = "A token in `access_token` and in the header is accepted. This affects every resource protected with `imgkit_authorize!`."
    refute_used(text, "class Imgkit::A\n  def access_token = params[:access_token]\nend\n")
    assert_used(text, "class Imgkit::A\n  before_action :imgkit_authorize!\nend\n")
    assert_used(text, "class Imgkit::A\n  before_action { imgkit_authorize! :read }\nend\n")
  end

  def test_a_comment_about_the_gem_does_not_make_the_word_its_own
    text = "The bind ignores `verify_mode`."
    refute_used(text, "# Runs in every Imgkit worker\nhttp.tap { |h| h.verify_mode = 1 }\n")
    assert_used(text, "Imgkit.configure { |c| c.verify_mode = 1 }\n")
  end

  # CVE-2026-101902 (axios), shortened: the instances that `create` makes are the safe way.
  CREATED = "## Affected Functionality\n\nAffected:\n\n- Default instance calls: `axios.request({ url })`.\n\nNot affected in the confirmed method PoC:\n\n" \
            "- `axios.get(url)` and other method aliases.\n- `axios.request({ url, method: 'GET' })`.\n- `axios.create().request({ url })` when it has its own defaults.\n\n" \
            "## Impact\n\nAn instance created with `axios.create()` remains unaffected. Applications that always use explicit methods, aliases such as " \
            "`axios.get()`, or instances created through `axios.create()` are not affected by it.\n"

  def test_a_list_of_what_is_not_affected
    read = ExposureAudit::AdvisoryNames.read("Gadget in the default instance", CREATED)
    assert_equal ["axios.request"], read[:all] - read[:advised] - read[:unaffected] - ["axios.get"]
    assert_includes read[:unaffected], "axios.create"
    # The list ends where the next paragraph starts.
    read = ExposureAudit::AdvisoryNames.read("", "Not affected:\n\n- `Foo.safe`\n\nThe flaw is in `Foo.load`.\n\n- `Foo.open` calls it.\n")
    assert_equal ["Foo.safe"], read[:advised]
  end

  def test_applications_that_use_a_name_and_are_not_affected
    unaffected = ->(text) { ExposureAudit::AdvisoryNames.read("", text)[:unaffected] }
    assert_equal ["Foo.safe"], unaffected.call("Applications that only use `Foo.safe` are not affected.")
    # Here the name is the vulnerable one: only a certain use of it, or none at all, is safe.
    ["Applications that use `Foo.load` with a fixed path are not affected.", "Applications that don't use `Foo.load` are not affected.",
     "Apps that use Foo without `Foo.load` aren't affected.", "Users who use `Foo.load` only for their own files are not affected."].each do |text|
      assert_equal [], unaffected.call(text), text
    end
  end

  CONFIRM = "A race condition in Devise's Confirmable module lets an attacker confirm an address. The `confirmation_token` and " \
            "`unconfirmed_email` fields get out of step.\n"
  CONFIRM_TITLE = "Devise has a confirmable \"change email\" race condition"
  CONFIRM_VIEW = "<% if resource.pending_reconfirmation? %><%= resource.unconfirmed_email %><% end %>\n"

  # Devise's generated views name `unconfirmed_email` in every app; only `:confirmable` in a model makes it matter.
  def test_a_devise_module_that_the_app_does_not_turn_on
    view = { gem: "devise", title: CONFIRM_TITLE, path: "app/views/devise/registrations/edit.html.erb" }
    v = refute_used(CONFIRM, CONFIRM_VIEW, **view)
    assert_equal "Likely", v[:verdict]
    assert_match(/Devise's `:confirmable`, which the app's own code does not turn on/, v[:reason])
    v = refute_used(CONFIRM, CONFIRM_VIEW, **view, title: "")
    assert_match(/does not turn on/, v[:reason])

    user = { gem: "devise", title: CONFIRM_TITLE, path: "app/models/user.rb" }
    use = "  def pending\n    unconfirmed_email\n  end\n"
    refute_used(CONFIRM, "class User\n  # Others are :confirmable and :lockable\n  devise :registerable, :lockable\n#{use}end\n", **user)
    refute_used(CONFIRM, "class User\n  devise :lockable\n  def x\n    devise_mapping.confirmable?\n  end\n#{use}end\n", **user)
    ["devise :lockable, :confirmable", "devise :lockable,\n         :confirmable", "devise(*%i[lockable confirmable])", "devise(*%i[\n    lockable\n    confirmable\n  ])",
     "devise(*(:confirmable if ENV['CONFIRM']))", "include Devise::Models::Confirmable"].each do |line|
      assert_used(CONFIRM, "class User\n  #{line}\n#{use}end\n", **user)
    end
  end

  def test_a_devise_advisory_that_is_not_about_a_module
    assert_used("`Devise::FailureApp` redirects anywhere.", "class Mine < Devise::FailureApp\nend\n", gem: "devise", path: "app/lib/mine.rb")
  end
end
