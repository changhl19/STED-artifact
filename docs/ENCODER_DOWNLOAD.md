# Download the encoder separately

This archive does not include the encoder files or their upstream model license.
The upstream model is [sentence-transformers/all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2), under
the upstream Apache-2.0 license. The MIT grant for STED does not cover the encoder.

| Upstream file | Local path | Expected SHA-256 |
| --- | --- | --- |
| [tokenizer.json](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/tokenizer.json) | models/all-MiniLM-L6-v2/tokenizer.json | be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037 |
| [onnx/model.onnx](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/onnx/model.onnx) | models/all-MiniLM-L6-v2/onnx/model.onnx | 6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452 |

Download the files directly from the upstream repository into the paths shown.
Check the SHA-256 hashes against metadata/encoder_files.json before use. If
either file does not match, do not treat it as the frozen encoder used for
the reported results. Saving the downloaded files under models/ keeps them
outside the tracked release.

The saved retrieval embeddings in data/ are research data artifacts, not
encoder weights. The model-free snapshot retains them along with the release
metadata. Checks that rerun the encoder require downloading both files first.
