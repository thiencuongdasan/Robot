# Robot

## Log Analyzer

`log_analyzer.py` is a zero-dependency command-line tool (Python 3.8+, stdlib only) for analyzing log files.

### Features

- Auto-detects timestamps in common formats (ISO 8601, syslog, Apache/nginx, US-style)
- Counts entries per log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`, ...)
- Groups similar error messages together (numbers, IPs, UUIDs, hex values are normalized)
- Hourly activity histogram with error markers
- Filters by level, regex keyword, and time range
- Reads multiple files, gzipped (`.gz`) files, or stdin
- Human-readable text report or JSON output

### Usage

```bash
# Basic analysis
python3 log_analyzer.py app.log

# Multiple files / gzipped logs / stdin
python3 log_analyzer.py app.log app.log.1.gz
cat app.log | python3 log_analyzer.py -

# Only ERROR lines, show top 20 message groups
python3 log_analyzer.py app.log --level ERROR --top 20

# Lines matching a regex (case-insensitive)
python3 log_analyzer.py app.log --grep "timeout|refused"

# Restrict to a time window
python3 log_analyzer.py app.log --since "2026-06-11 08:00" --until "2026-06-11 12:00"

# Machine-readable output
python3 log_analyzer.py app.log --json > report.json
```

### Example

```bash
python3 log_analyzer.py examples/sample.log
```

produces a report with total line counts, the time range covered, a per-level
breakdown with bar charts, the most frequent (error) messages, an hourly
activity histogram, and a few raw sample error lines.

### Options

| Option      | Description                                              | Default |
| ----------- | -------------------------------------------------------- | ------- |
| `--level`   | Only analyze lines with this level (e.g. `ERROR`)        | all     |
| `--grep`    | Only analyze lines matching this regex (case-insensitive) | none    |
| `--since`   | Ignore lines before this time (`YYYY-MM-DD [HH:MM[:SS]]`) | none    |
| `--until`   | Ignore lines after this time                              | none    |
| `--top`     | Number of top message groups to show                      | 10      |
| `--samples` | Number of raw error lines to include in the report        | 5       |
| `--json`    | Output the report as JSON                                 | off     |

### Running the tests

```bash
python3 -m unittest -v
```
