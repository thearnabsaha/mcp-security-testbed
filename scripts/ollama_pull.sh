set -e
M=$HOME/.ollama/models; name=$1; tag=$2
mkdir -p $M/blobs $M/manifests/registry.ollama.ai/library/$name
mf=$M/manifests/registry.ollama.ai/library/$name/$tag
curl -fsSL -H "Accept: application/vnd.docker.distribution.manifest.v2+json" https://registry.ollama.ai/v2/library/$name/manifests/$tag -o $mf
for d in $(grep -o 'sha256:[a-f0-9]*' $mf | sort -u); do
  f=$M/blobs/sha256-${d#sha256:}; [ -s $f ] || curl -fsSL -L https://registry.ollama.ai/v2/library/$name/blobs/$d -o $f
done
echo done $name:$tag
