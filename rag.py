import chromadb
from sentence_transformers import SentenceTransformer

_model = SentenceTransformer("paraphrase-multilingual-MiniLM-L12-v2")
_col = chromadb.PersistentClient(path="kb_db").get_collection("playbooks")


def search_playbooks(question, n_results=3):
    emb = _model.encode([question]).tolist()
    res = _col.query(query_embeddings=emb, n_results=n_results)
    return [
        {"source": m["source"], "section": m["section"], "text": d}
        for d, m in zip(res["documents"][0], res["metadatas"][0])
    ]


