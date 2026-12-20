pin "application", preload: true
pin "lodash", to: "https://ga.jspm.io/npm:lodash@4.17.15/lodash.js"
pin "@hotwired/stimulus", to: "stimulus.min.js", preload: true
pin "marked" # @0.3.6
pin "dompurify", to: "https://cdn.jsdelivr.net/npm/dompurify@2.0.7/dist/purify.es.js"
pin_all_from "app/javascript/controllers", under: "controllers"
