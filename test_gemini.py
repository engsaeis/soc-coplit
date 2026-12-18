from google import genai

MODEL = "gemini-3.5-flash"

client = genai.Client()
r = client.models.generate_content(
    model=MODEL,
    contents="Say hello in one short sentence.",
)
print(r.text)