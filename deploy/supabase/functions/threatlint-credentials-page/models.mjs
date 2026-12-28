// Made by web/scripts/credential-bindings.cjs from web/lib/model-lists.cjs. Do not edit it.
/**
 * How the list of a model service is asked for, and which of its models can run a review: once, for the
 * Workbench (model-catalog.cjs) and for the confirmation page's function, which cannot load the
 * Workbench's modules and has this file as threatlint-credentials-page/models.mjs
 * (scripts/credential-bindings.cjs). So it requires nothing, and says nothing of how a request is made.
 *
 *   listedModels(provider, { address, key, bearer }, { read, modelFamily }) -> [{ id, name }]
 *     provider      claude, openai, gemini, grok or bedrock-models
 *     address       where the service is, without the path of its list
 *     bearer        the key of claude is a token, which goes in the Authorization header
 *     read(url, headers)   resolves to the JSON that is there, or refuses
 *     modelFamily   bedrockModelFamily (model-providers.cjs)
 *   DAYBREAK_BLUE   Bedrock's Daybreak Blue, which no list names
 */
const DAYBREAK_BLUE = Object.freeze({
  id: 'openai.gpt-daybreak-blue-5.6-sol',
  name: 'Daybreak Blue · GPT-5.6 Sol',
});
const named = ids => ids.map(id => ({ id, name: id }));

async function claudeModels({ address, key, bearer }, { read }) {
  const headers = {
    'anthropic-version': '2023-06-01',
    ...(bearer ? { Authorization: `Bearer ${key}` } : { 'x-api-key': key }),
  };
  const models = [];
  let after = '';
  for (let page = 0; page < 5; page++) {
    const data = await read(
      `${address}/v1/models?limit=100${after ? `&after_id=${encodeURIComponent(after)}` : ''}`,
      headers,
    );
    for (const model of data.data || [])
      if (typeof model.id === 'string')
        models.push({ id: model.id, name: model.display_name || model.id });
    if (!data.has_more || !data.last_id) break;
    after = data.last_id;
  }
  return models;
}

/** The rest answer in the form of OpenAI's list. Each says which of the names in it can run a review. */
const CHOOSE = {
  // Only chat-capable families; embeddings, audio, image, and moderation models cannot run a review.
  openai: ids =>
    ids
      .filter(
        id =>
          /^(gpt-|o\d|chatgpt-)/.test(id) &&
          !/(audio|realtime|transcribe|tts|image|search|embedding)/.test(id),
      )
      .sort(),
  // The OpenAI-compatible list names models "models/<id>"; reviews need text chat models with tool calling.
  gemini: ids =>
    ids
      .map(id => id.replace(/^models\//, ''))
      .filter(id => /^gemini-/.test(id) && !/(embedding|image|tts|live|audio|aqa|vision)/.test(id))
      .sort()
      .reverse(),
  // The list also names image and video generation models (grok-imagine-…), which cannot run a review.
  // Multi-agent models answer only through the Responses API, not Chat Completions.
  grok: ids =>
    ids
      .filter(id => /^grok-/.test(id) && !/(imagine|image|video|multi-agent)/.test(id))
      .sort()
      .reverse(),
  // Mantle lists every model it serves; Claude runs on the bedrock provider and Daybreak Blue on its own, and
  // embedding, image and speech models cannot run a review.
  'bedrock-models': (ids, modelFamily) =>
    ids
      .filter(
        id =>
          !/^(?:anthropic\.|openai\.gpt-daybreak)/.test(modelFamily(id)) &&
          !/(embed|rerank|image|canvas|video|speech|tts|transcribe|whisper|reel)/.test(id),
      )
      .sort(),
};

async function listedModels(provider, service, { read, modelFamily }) {
  if (provider === 'claude') return claudeModels(service, { read });
  const data = await read(`${service.address}/models`, { Authorization: `Bearer ${service.key}` });
  const ids = (data.data || []).map(model => model?.id).filter(id => typeof id === 'string');
  return named(CHOOSE[provider](ids, modelFamily));
}

export { listedModels, DAYBREAK_BLUE };

/** Where each service is, and bedrockModelFamily of web/lib/model-providers.cjs. */
export const ADDRESSES = Object.freeze({"claude":"https://api.anthropic.com","openai":"https://api.openai.com/v1","gemini":"https://generativelanguage.googleapis.com/v1beta/openai","grok":"https://api.grok.com/v1"});
export const bedrockModelFamily = model =>
  model.trim().replace(/^(?:us|eu|apac|global|jp|au|ca|us-gov)\./, '');
