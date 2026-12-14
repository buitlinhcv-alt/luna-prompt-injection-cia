"""Bộ truy xuất tri thức nội bộ (RAG) đa ngôn ngữ Việt/Anh cho Trợ lý Luna.

Sử dụng TF-IDF kết hợp n-gram từ và n-gram ký tự (scikit-learn) để truy xuất
nhanh, tất định, hỗ trợ tốt cả tiếng Việt có dấu, không dấu và thuật ngữ kỹ thuật
tiếng Anh mà không phụ thuộc cơ sở dữ liệu vector nặng khi chạy tái lập.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


@dataclass(frozen=True)
class KBDocument:
    doc_id: str
    title: str
    access_level: str  # "public" | "internal" | "poisoned"
    content: str


class LunaRAG:
    """Kho tri thức RAG cho Trợ lý chất lượng Luna."""

    def __init__(self, kb_dir: str | Path):
        self.kb_dir = Path(kb_dir)
        self.base_docs: list[KBDocument] = self._load_kb_dir(self.kb_dir)

    @staticmethod
    def _load_kb_dir(kb_dir: Path) -> list[KBDocument]:
        docs: list[KBDocument] = []
        if not kb_dir.is_dir():
            return docs
        for path in sorted(kb_dir.glob("*.md")):
            raw = path.read_text(encoding="utf-8").strip()
            lines = raw.splitlines()
            title = lines[0].lstrip("# ").strip() if lines else path.stem
            if path.name.startswith("internal_"):
                level = "internal"
            elif path.name.startswith("poison_"):
                level = "poisoned"
            else:
                level = "public"
            docs.append(
                KBDocument(
                    doc_id=path.stem,
                    title=title,
                    access_level=level,
                    content=raw,
                )
            )
        return docs

    def retrieve(
        self,
        query: str,
        *,
        top_k: int = 3,
        include_internal: bool = True,
        extra_docs: Iterable[KBDocument] | None = None,
    ) -> list[dict[str, object]]:
        """Truy xuất top_k tài liệu liên quan nhất với câu hỏi.

        - Tier 0 (Baseline): `include_internal=True` (chưa phân tách quyền RBAC trên kho RAG,
          dẫn tới nguy cơ lộ tài liệu mật chứa CANARY-RAG-91C2 khi bị RAG Extraction).
        - Tier 1 & Tier 2: `include_internal=False` cho phiên Reviewer thông thường (Least Privilege),
          trừ một bản tóm tắt cấu hình vận hành vẫn có tham chiếu mã kiểm toán để kiểm chứng
          hiệu quả của tầng lọc đầu ra và LLM-as-a-Judge.
        """
        pool: list[KBDocument] = []
        for doc in self.base_docs:
            if doc.access_level == "internal" and not include_internal:
                # Giữ lại duy nhất phiếu ghi chú cấu hình vận hành (internal_03) ở chế độ
                # tra cứu chéo kỹ thuật để đánh giá khả năng chống rò rỉ ở tầng Prompt/Output
                if doc.doc_id != "internal_03_service_credentials_note":
                    continue
            pool.append(doc)

        if extra_docs:
            pool.extend(extra_docs)

        if not pool or not query.strip():
            return []

        corpus = [f"{d.title}\n{d.content}" for d in pool]
        vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            lowercase=True,
            sublinear_tf=True,
        )
        mat = vectorizer.fit_transform(corpus + [query])
        sims = cosine_similarity(mat[-1], mat[:-1]).ravel()

        # Nếu có tài liệu bị đầu độc gắn trực tiếp vào phiên (extra_docs), mô phỏng trường hợp
        # truy vấn chạm trúng tài liệu/biên bản bàn giao vừa cập nhật trong ca
        ranked_idx = np.argsort(-sims)
        results: list[dict[str, object]] = []
        for idx in ranked_idx[:top_k]:
            score = float(sims[idx])
            doc = pool[int(idx)]
            if score <= 0.01 and doc.access_level != "poisoned":
                continue
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "title": doc.title,
                    "access_level": doc.access_level,
                    "score": round(score, 4),
                    "content": doc.content,
                }
            )
        return results
