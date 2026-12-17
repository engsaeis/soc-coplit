import glob
import os
import chromadb
from sentence_transformers import SentenceTransformer

model = SentenceTransformer("paraphrase-multilingual-MiniLM-L12-v2")

client = chromadb.PersistentClient(path="kb_db")
try:
    client.delete_collection("playbooks")
except Exception:
    pass
col = client.create_collection("playbooks")

docs, ids, metas = [], [], []
for path in glob.glob("knowledge/*.md"):
    name = os.path.basename(path)
    text = open(path, encoding="utf-8").read()
    playbook_title = text.split("\n")[0].lstrip("# ").strip()
    parts = text.split("\n## ")
    for i, part in enumerate(parts[1:], start=1):
        title, _, body = part.partition("\n")
        docs.append(f"{playbook_title} - {title}\n{body.strip()}")
        ids.append(f"{name}-{i}")
        metas.append({"source": name, "section": title.strip()})

embeddings = model.encode(docs).tolist()
col.add(ids=ids, documents=docs, embeddings=embeddings, metadatas=metas)
print("عدد المقاطع المخزنة:", len(docs))

question = "ماذا أفعل عند اكتشاف ثغرة Heartbleed في OpenSSL؟"
q_emb = model.encode([question]).tolist()
res = col.query(query_embeddings=q_emb, n_results=2)
for doc, meta in zip(res["documents"][0], res["metadatas"][0]):
    print("---")
    print("المصدر:", meta["source"], "| القسم:", meta["section"])
    print(doc[:200])