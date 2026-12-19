# plugins/

Drop your own checks here. Any `*.sh` file with `# AF-*` header lines is auto-discovered by `af-tools`
(no registration step). Plugins run after the built-in modules and obey the same contract
(exit 0/1/2, call `finish_module`). Example: `plugins/90-example-hello.sh`.
