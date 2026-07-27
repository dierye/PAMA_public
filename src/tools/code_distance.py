import re
import difflib
import torch
import numpy as np
from transformers import AutoTokenizer, AutoModel
from sklearn.metrics.pairwise import cosine_similarity
from tree_sitter_languages import get_parser

class CodeDistanceCalculator:
    def __init__(self, model_name='distilbert-base-uncased'):
        """
        Initialize the code distance calculator.
        :param model_name: The name of the model used to calculate semantic vectors.
        """
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModel.from_pretrained(model_name)
        # Use CPU to avoid failures in environments with incomplete GPU/CUDA support.
        self.device = torch.device('cpu')
        self.model.to(self.device)
        self.model.eval()

        # Initialize the C language AST parser
        self.c_parser = get_parser("c")

    def get_semantic_embedding(self, code):
        """
        Use the BERT model to obtain the semantic feature vector of the code.
        """
        inputs = self.tokenizer(code, return_tensors='pt', truncation=True, max_length=512, padding='max_length')
        inputs = {k: v.to(self.device) for k, v in inputs.items()}

        with torch.no_grad():
            outputs = self.model(**inputs)
            # Use the [CLS] token output as the code representation.
            embeddings = outputs.last_hidden_state[:, 0, :].cpu().numpy()

        return embeddings

    def compute_semantic_distance(self, code1, code2):
        """
        Calculate the semantic cosine distance (1 - Cosine Similarity) between two code snippets.
        """
        vec1 = self.get_semantic_embedding(code1)
        vec2 = self.get_semantic_embedding(code2)

        similarity = cosine_similarity(vec1, vec2)[0][0]
        # Distance = 1 - Similarity
        return 1.0 - similarity

    def _extract_ast_edges(self, code):
        """
        Use tree-sitter to extract AST parent-child node relationship pairs (Edges) of C code.
        """
        # Parse the source directly; callers may remove comments beforehand if needed.
        tree = self.c_parser.parse(code.encode("utf-8"))

        edges = set()
        def walk(node):
            for child in node.children:
                # Retain named nodes to exclude punctuation-only syntax nodes.
                if node.is_named and child.is_named:
                    edges.add((node.type, child.type))
                walk(child)

        walk(tree.root_node)
        return edges

    def compute_structural_distance(self, code1, code2):
        """
        Calculate the "structural" distance between two C code snippets.
        Improvement: Calculate the Jaccard distance of these two sets by extracting all parent node -> child node relationship pairs in the AST.
        Jaccard distance = 1 - (intersection size / union size), the result is strictly kept between [0, 1].
        """
        edges1 = self._extract_ast_edges(code1)
        edges2 = self._extract_ast_edges(code2)

        if not edges1 and not edges2:
            return 0.0

        intersection = len(edges1.intersection(edges2))
        union = len(edges1.union(edges2))

        jaccard_similarity = intersection / union if union > 0 else 1.0
        distance = 1.0 - jaccard_similarity

        return round(distance, 4)

    def compute_combined_distance(self, code1, code2, w_vec=0.5, w_struct=0.5):
        """
        Returns a tuple containing semantic distance, structural distance, and weighted average score.
        """
        d_vec = self.compute_semantic_distance(code1, code2)
        d_struct = self.compute_structural_distance(code1, code2)

        weighted_score = w_vec * d_vec + w_struct * d_struct

        return d_vec, d_struct, round(weighted_score, 4)

if __name__ == "__main__":
    # Example usage
    calculator = CodeDistanceCalculator()

    code_a = "def add(a, b): return a + b"
    code_b = "def sum_nums(x, y): return x + y"
    code_c = "def sub(a, b): return a - b"

    # The parser targets C; the Python example below is for demonstration only.
    print("Calculate A and B (different variable names, similar semantic structures):")
    d_vec, d_struct, dist = calculator.compute_combined_distance(code_a, code_b)
    print(f"D_vec: {d_vec:.4f}, D_struct: {d_struct:.4f}, Weighted: {dist:.4f}")

    print("\\nCalculate A and C (same structure, slightly different semantics):")
    d_vec, d_struct, dist = calculator.compute_combined_distance(code_a, code_c)
    print(f"D_vec: {d_vec:.4f}, D_struct: {d_struct:.4f}, Weighted: {dist:.4f}")
