# ITGC Audit Analytics (Access Control Monitor)

A portfolio project that simulates an automated IT audit analytics pipeline using full-population access logs.

## Run locally
```bash
pip install -r requirements.txt
python pipeline/generate_synthetic.py
python pipeline/build_duckdb.py
streamlit run app/streamlit_app.py
```

## Deploy
Deployed on Streamlit Community Cloud.
