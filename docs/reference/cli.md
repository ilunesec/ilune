# Command reference

<!-- Written from the command tree by TestCLIReferenceIsCurrent in cmd/ilune; to change it, change the commands and run ILUNE_WRITE_REFERENCE=1 go test ./cmd/ilune -run TestCLIReferenceIsCurrent. -->

`ilune` is the scanner. Each command below shows its help, as `ilune <command> --help` prints it.

## ilune

The ilune command is the scanner: it discovers and inventories non-human
identities, and uploads them to the control plane, ilune-server.

Connectors: azure, entra

Exit codes:
  0    complete, or complete with warnings
  1    failed, or the stream could not be written in full
  2    partial: a required coverage unit is not complete
  3    invalid configuration or usage: nothing was scanned, or, with several
       sources, one of them was refused before it was read
  130  cancelled

```text
Usage:
  ilune [flags]
  ilune [command]

Available Commands:
  check       Predict which areas each selected source's credential can read
  completion  Generate the autocompletion script for the specified shell
  ping        Check sign-ins and report this scanner to the control plane
  run         Run until stopped, scanning what the control plane asks for
  scan        Scan the selected sources and write one record stream each
  upload      Send scan files to the control plane
  validate    Check the scanner configuration without contacting anything

Flags:
      --version   print the version

Use "ilune [command] --help" for more information about a command.
```

## ilune check

First try every address that a scan of the selected sources calls, and the server if the file names one, with no credential or token. "Connected" means only that the address answered: a key vault's firewall or a missing permission can still stop the scanner, and the results show it. The addresses that the configuration gives are shown first, and key vaults after the check, which can take minutes if an address does not answer. Then predict, for each source --source selects, which coverage units its credential can read, with why and what to do where Ilune can tell. For Azure it asks every subscription and every key vault, so it takes longer in a large tenant. Exits with the worst result among the sources: 3 when one could not be set up, 1 when a check failed or could not determine access to any area of a source.

```text
Usage:
  ilune check [flags]

Examples:
  ilune check                        # every source
  ilune check --source prod-entra
  ilune check -s prod-entra --json

Flags:
  -c, --config string    the scanner configuration (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
      --json             write the results as JSON
  -s, --source strings   the sources to use, by key: all, a key, keys separated by commas, or the flag repeated (default all)
```

## ilune completion

Generate the autocompletion script for ilune for the specified shell.
See each sub-command's help for details on how to use the generated script.


```text
Usage:
  ilune completion [command]

Available Commands:
  bash        Generate the autocompletion script for bash
  fish        Generate the autocompletion script for fish
  powershell  Generate the autocompletion script for powershell
  zsh         Generate the autocompletion script for zsh

Use "ilune completion [command] --help" for more information about a command.
```

## ilune completion bash

Generate the autocompletion script for the bash shell.

This script depends on the 'bash-completion' package.
If it is not installed already, you can install it via your OS's package manager.

To load completions in your current shell session:

	source <(ilune completion bash)

To load completions for every new session, execute once:

#### Linux:

	ilune completion bash > /etc/bash_completion.d/ilune

#### macOS:

	ilune completion bash > $(brew --prefix)/etc/bash_completion.d/ilune

You will need to start a new shell for this setup to take effect.


```text
Usage:
  ilune completion bash

Flags:
      --no-descriptions   disable completion descriptions
```

## ilune completion fish

Generate the autocompletion script for the fish shell.

To load completions in your current shell session:

	ilune completion fish | source

To load completions for every new session, execute once:

	ilune completion fish > ~/.config/fish/completions/ilune.fish

You will need to start a new shell for this setup to take effect.


```text
Usage:
  ilune completion fish [flags]

Flags:
      --no-descriptions   disable completion descriptions
```

## ilune completion powershell

Generate the autocompletion script for powershell.

To load completions in your current shell session:

	ilune completion powershell | Out-String | Invoke-Expression

To load completions for every new session, add the output of the above command
to your powershell profile.


```text
Usage:
  ilune completion powershell [flags]

Flags:
      --no-descriptions   disable completion descriptions
```

## ilune completion zsh

Generate the autocompletion script for the zsh shell.

If shell completion is not already enabled in your environment you will need
to enable it.  You can execute the following once:

	echo "autoload -U compinit; compinit" >> ~/.zshrc

To load completions in your current shell session:

	source <(ilune completion zsh)

To load completions for every new session, execute once:

#### Linux:

	ilune completion zsh > "${fpath[1]}/_ilune"

#### macOS:

	ilune completion zsh > $(brew --prefix)/share/zsh/site-functions/_ilune

You will need to start a new shell for this setup to take effect.


```text
Usage:
  ilune completion zsh [flags]

Flags:
      --no-descriptions   disable completion descriptions
```

## ilune ping

Check the sign-in of each source --source selects, as ilune check does, then report this scanner to the control plane in the configuration's server section: its version, its host name, every source in the file by name and integration, and the sign-in result of each source whose check is conclusive, never a setting or a credential. Prints the control plane's response and any requested scans. Requires a scanner token. Optional in a pipeline because each upload also reports the scanner. Exits with the worst result.

```text
Usage:
  ilune ping [flags]

Examples:
  ilune ping                       # check every sign-in, report the scanner
  ilune ping -s prod-entra         # check one sign-in; every source is still reported

Flags:
  -c, --config string    the scanner configuration (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
  -s, --source strings   the sources to use, by key: all, a key, keys separated by commas, or the flag repeated (default all)
```

## ilune run

Run until stopped. Each cycle, ping the control plane in the configuration's server section, scan the sources its reply asks for, at most 4 at a time, upload each as it ends, then wait --cycle before pinging again. While it scans, it also pings every 30 s, so that Ilune knows it is still working. Scans only on request. At the start it also tests the sign-in of each source, and reports each conclusive result. A failed ping or upload is tried again next cycle and never stops the loop. Nothing is kept on disk between cycles. Stopping it (Ctrl-C or SIGTERM) cancels the scans in progress without uploading them, so the next start runs them, and exits 0. Needs a scanner token.

```text
Usage:
  ilune run [flags]

Examples:
  ilune run                         # ping every 30 s, scan what Ilune asks for
  ilune run -c /etc/ilune/ilune.yaml --cycle 1m

Flags:
  -c, --config string    the scanner configuration (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
      --cycle duration   how long to wait between pings, such as 45s or 2m; at least 10s (default 30s)
```

## ilune scan

Scan the sources --source selects, at most 4 at a time, and write each one's record stream to <key>.ndjson in --output-dir, readable by you alone. A file is replaced only once its whole stream has been written. One source failing does not stop the others: the exit code is the worst result among them, and the summary names the sources that caused it. With --upload, each stream is also sent to the control plane in the configuration's server section as its scan ends, as ilune upload sends it; a source scanned but not uploaded counts as failed.

```text
Usage:
  ilune scan [flags]

Examples:
  ilune scan                                 # every source, into this folder
  ilune scan --source prod-entra             # one source, into prod-entra.ndjson
  ilune scan -s prod-entra,staging-azure -o scans
  ilune scan -s prod-entra -o - > x.ndjson  # one source, to standard output
  ilune scan -o scans --upload               # and send each to server.url as it ends

Flags:
      --area strings        the areas to scan, such as applications or secrets/<vault name>: an area, areas separated by commas, or the flag repeated (default all); only when one source is selected
  -c, --config string       the scanner configuration (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
  -o, --output-dir string   the folder to write <key>.ndjson in, or - for standard output when one source is selected (default ".")
  -s, --source strings      the sources to use, by key: all, a key, keys separated by commas, or the flag repeated (default all)
      --upload              send each stream to the control plane in the configuration's server section as its scan ends
```

## ilune upload

Send scan files to the control plane over its API, from any machine or pipeline. A folder sends every .ndjson file in it. Each file goes to the source in Ilune whose integration and settings match its header. The address and token come from the scanner configuration's server section, or from --server (else $ILUNE_SERVER) with --token-file (else $ILUNE_TOKEN_FILE or $ILUNE_TOKEN). A busy or restarting control plane is tried again up to 3 times. Exits with the worst result among the files.

```text
Usage:
  ilune upload <file or folder>... [flags]

Examples:
  ilune upload scans/             # every .ndjson file, to server.url
  ilune upload -c ilune.yaml scans/entra-prod.ndjson
  ilune upload --server https://ilune.example.com --token-file token.txt scans/

Flags:
  -c, --config string                 the scanner configuration whose server section to use (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
      --override-deletion-threshold   mark records absent and retire instances even when the deletion threshold would hold them; with a scanner's token, only when an Operator's scan request asked for it
      --server string                 the control plane's address, such as https://ilune.example.com, without a scanner configuration (default $ILUNE_SERVER)
      --token-file string             a file holding the API token
```

## ilune validate

Check the scanner configuration (ilune.yaml) without contacting a source or the control plane, and print each problem with its line and column. Exits 0 when the file is valid, warnings included, and 3 when it is not. --schema prints the same rules as a JSON Schema, for editors.

```text
Usage:
  ilune validate [flags]

Examples:
  ilune validate
  ilune validate --config ci/ilune.yaml
  ilune validate --json
  ilune validate --schema > ilune.schema.json

Flags:
  -c, --config string   the scanner configuration, or - for standard input (default $ILUNE_CONFIG, else ~/.config/ilune/ilune.yaml)
      --json            write the result as JSON
      --schema          print the file's JSON Schema instead
```
