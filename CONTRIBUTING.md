# Contributing to FREEOSINT

## Start with an issue

Search [existing issues](https://github.com/hanyxd/FREEOSINT/issues) and check [troubleshooting](TROUBLESHOOTING.md) first. Use [the issue chooser](https://github.com/hanyxd/FREEOSINT/issues/new/choose) for a bug, question, typo or feature idea. A short, reproducible example is especially useful.

Keep examples fictional. Leave out API keys, private documents, exported reviews, personal identifiers and unredacted logs.

## Try a first contribution

Open [Source Desk](static/source-desk.html) locally in a browser. The file contains its own styles, example and editor. You can test a change without starting a server or configuring a model.

- Try the review with a keyboard or a narrow window. Describe anything you cannot reach or read.
- Suggest a fictional claim and two short, conflicting excerpts. Explain what each one establishes and what remains uncertain.
- Compare a Markdown export with the original. Check dates, multilingual text and notes.

## Submit changes

Discuss small fixes in an issue first. For feature work, create a branch, include relevant tests and open one pull request for related changes. Explain what a user can now do and how you checked it. For visual changes, include a screenshot with fictional data.

Run the offline checks from the repository root in a Python 3.11 virtual environment with Google Chrome installed.

```sh
python -m pip install -r requirements.txt -r tests/requirements.txt
python -m pyflakes *.py tests/*.py
python -m unittest discover -s tests -t .
python -m unittest tests.source_desk_browser -v
```

The last command exercises the actual HTML file in offline Chrome. It also works with just Playwright and Chrome installed. No live API keys are required. For more on the existing model tests, see [tests/README.md](tests/README.md).

## Maintainer notes

Merging a pull request runs no release job. The release workflow requires a manual run on `main`, the repository variable `DOCKERHUB_USERNAME`, and the secret `DOCKER_ACCESS_TOKEN`. The registry file is a template. Its example image and version are replaced at release time. Build the desktop image locally for development.
