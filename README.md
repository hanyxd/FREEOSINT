# FREEOSINT

**Compare public sources, explain what changed, and keep the evidence with your conclusion.**

[Download Source Desk](https://github.com/hanyxd/FREEOSINT/raw/refs/heads/main/static/source-desk.html) · [Streamlit app](#streamlit-app) · [Troubleshooting](TROUBLESHOOTING.md) · [Contribute](CONTRIBUTING.md)

**Did the Harbor Line open on June 1?** The poster says yes. A photo shows a ferry leaving the pier that morning. Read the service bulletin and the passenger log before you decide what actually opened.

[![Source Desk showing four fictional sources and the May 29 bulletin that challenges the advertised opening date](.github/assets/source-desk.png)](static/source-desk.html)

## Try the example offline

1. Save [`source-desk.html`](static/source-desk.html) with GitHub’s **Download raw file** button and open it in a modern browser. If you see the source code, save the file with the `.html` extension.
2. Select **Photograph from Pier 4**. Does the photo prove that passengers were on board? Choose **Supports**, **Challenges** or **Context** and write down why.
3. Check the log, edit the conclusion, then select **Export**. Choose Markdown for a report, print for a PDF, or JSON to reopen your work later.

Use **New review** to check your own claim. Add up to 100 documents with dates, citations and excerpts. The labels reflect your judgment. Source Desk never assigns a verdict by counting votes.

**One file, no account, no API key.** Source Desk runs in your browser without network access. It treats references as text and keeps edits in memory. Export JSON before closing the tab. **Open** reads Source Desk JSON only. Anyone with an exported file can read its contents.

## Streamlit app

The optional Streamlit app supports model-assisted reports, saved investigations and follow-up questions. It also offers the offline HTML download when no model is configured. The repository includes a graph view and an MCP server for compatible clients. These are separate from Source Desk.

### Run the Streamlit app with Docker

From a local checkout, copy [`.env.example`](.env.example) to `.env` if you do not have one yet. Configure the provider you use. The image includes Tor, so the Docker setup needs no separate host installation.

```sh
docker build -t freeosint:latest .
docker run --rm \
  --env-file .env \
  --add-host=host.docker.internal:host-gateway \
  -v freeosint-investigations:/app/investigations \
  -p 127.0.0.1:8501:8501 \
  freeosint:latest
```

Open [localhost:8501](http://localhost:8501). The named volume keeps reports across restarts. If your existing reports are in another volume, reuse its name. For local models and provider settings, see [configuration](.env.example) and [troubleshooting](TROUBLESHOOTING.md).

The Streamlit app can make network requests. Hosted models can receive your inputs and source material, and providers may charge for usage. Keep API keys and private reports out of issues and commits. Use public material responsibly, respect permissions, and check generated claims against original documents.

## Get involved

If this helped you check a claim, **star FREEOSINT** so you can find it again. A useful first contribution is a short fictional example where two documents disagree. [Suggest one or report a bug](https://github.com/hanyxd/FREEOSINT/issues/new/choose).

See the [contribution guide](CONTRIBUTING.md) for local checks and the [MIT license](LICENSE) for reuse. FREEOSINT builds on [Robin](https://github.com/apurvsinghgautam/robin) by Apurv Singh Gautam. Some existing configuration variables and tool names retain the `ROBIN_` and `robin_` prefixes for compatibility.
