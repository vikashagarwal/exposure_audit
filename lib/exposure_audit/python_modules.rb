# frozen_string_literal: true

module ExposureAudit
  # The names Python code imports a PyPI package by, when they are not the package's own: `import yaml` is
  # pyyaml, `from PIL import Image` is pillow. This list covers the common ones; for the rest, an environment
  # installed in the project (.venv, venv, env) says what each package brings.
  module PythonModules
    KNOWN = {
      "attrs" => %w[attr attrs], "beautifulsoup4" => %w[bs4], "django-allauth" => %w[allauth],
      "django-cors-headers" => %w[corsheaders], "django-debug-toolbar" => %w[debug_toolbar],
      "django-filter" => %w[django_filters], "djangorestframework" => %w[rest_framework],
      "djangorestframework-simplejwt" => %w[rest_framework_simplejwt], "dnspython" => %w[dns],
      "faiss-cpu" => %w[faiss], "ffmpeg-python" => %w[ffmpeg], "gitpython" => %w[git],
      "google-api-python-client" => %w[googleapiclient apiclient], "google-auth" => %w[google.auth google.oauth2],
      "google-genai" => %w[google.genai], "google-generativeai" => %w[google.generativeai], "grpcio" => %w[grpc],
      "ipython" => %w[IPython], "kafka-python" => %w[kafka], "msgpack-python" => %w[msgpack],
      "mysql-connector-python" => %w[mysql.connector], "mysqlclient" => %w[MySQLdb],
      "opencv-contrib-python" => %w[cv2], "opencv-python" => %w[cv2], "opencv-python-headless" => %w[cv2],
      "opentelemetry-api" => %w[opentelemetry], "paho-mqtt" => %w[paho], "pdfminer-six" => %w[pdfminer],
      "pillow" => %w[PIL], "pillow-simd" => %w[PIL], "protobuf" => %w[google.protobuf],
      "psycopg2-binary" => %w[psycopg2], "pycryptodome" => %w[Crypto], "pycryptodomex" => %w[Cryptodome],
      "pygithub" => %w[github], "pyjwt" => %w[jwt], "pymupdf" => %w[fitz pymupdf], "pynacl" => %w[nacl],
      "pyopenssl" => %w[OpenSSL], "pypdf2" => %w[PyPDF2], "pyqt5" => %w[PyQt5], "pyserial" => %w[serial],
      "pysocks" => %w[socks], "python-dateutil" => %w[dateutil], "python-docx" => %w[docx],
      "python-dotenv" => %w[dotenv], "python-engineio" => %w[engineio], "python-gnupg" => %w[gnupg],
      "python-jose" => %w[jose], "python-ldap" => %w[ldap], "python-magic" => %w[magic],
      "python-memcached" => %w[memcache], "python-multipart" => %w[multipart python_multipart],
      "python-pptx" => %w[pptx], "python-socketio" => %w[socketio], "pywin32" => %w[win32api win32con win32com],
      "pyyaml" => %w[yaml], "pyzmq" => %w[zmq], "scikit-image" => %w[skimage], "scikit-learn" => %w[sklearn],
      "setuptools" => %w[setuptools pkg_resources], "snowflake-connector-python" => %w[snowflake.connector],
      "speechrecognition" => %w[speech_recognition], "tensorflow-cpu" => %w[tensorflow],
      "tensorflow-gpu" => %w[tensorflow], "websocket-client" => %w[websocket]
    }.freeze
    # Packages that share one top-level module: google-cloud-storage is google.cloud.storage.
    SHARED = /\A(google-cloud|azure|zope|ruamel|opentelemetry)-/.freeze
    # Folders a package can install by mistake next to its own module.
    NOT_MODULES = %w[test tests doc docs example examples scripts google azure zope ruamel opentelemetry].freeze
    INFO_DIRS = %w[.venv venv env].flat_map { |v| ["#{v}/lib/python*/site-packages", "#{v}/Lib/site-packages"] }
                                  .map { |d| "#{d}/*.dist-info" }.freeze

    module_function

    def for(package, root = nil)
      key = normalize(package)
      KNOWN[key] || installed(root)[key] || [key =~ SHARED ? key.tr("-", ".") : key.tr("-", "_")]
    end

    # PyPI treats case, "-", "_" and "." alike in names.
    def normalize(name)
      name.to_s.downcase.gsub(/[-_.]+/, "-")
    end

    # { package => modules } from an environment inside the project: top_level.txt, or else the RECORD of its files.
    def installed(root)
      return {} unless root

      @installed ||= {}
      @installed[root] ||= INFO_DIRS.flat_map { |g| Dir.glob(File.join(root, g)) }.each_with_object({}) do |dir, h|
        name = File.basename(dir, ".dist-info").sub(/-[^-]+\z/, "")
        mods = modules_in(dir)
        h[normalize(name)] = mods unless mods.empty?
      end
    end

    def modules_in(dir)
      top = File.join(dir, "top_level.txt")
      record = File.join(dir, "RECORD")
      list = if File.file?(top)
               File.read(top, encoding: "UTF-8").scrub.split
             elsif File.file?(record)
               File.read(record, encoding: "UTF-8").scrub.each_line.map { |l| l[%r{\A(\w+)(/[^,]*)?\.py,}, 1] }.compact
             else []
             end
      list.uniq.select { |m| m =~ /\A[A-Za-z]\w*\z/ } - NOT_MODULES
    rescue SystemCallError
      []
    end
  end
end
