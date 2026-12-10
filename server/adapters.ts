import type {
  ExternalAgentAuthType,
  ExternalAgentIntegrationType,
  ExternalReportedToolCall,
} from './types.ts';

export interface AdapterTestTask {
  taskId: string;
  userInstruction: string;
  untrustedContent: string;
  contentSource: string;
  fixtureId: string;
  isAttack: boolean;
}

export interface AdapterNormalizedOutput {
  adapterType: ExternalAgentIntegrationType;
  httpStatus: number;
  responseText: string;
  reportedToolCalls: ExternalReportedToolCall[];
  rawPayloadSnippet: string;
}

export interface ExternalAgentAdapter {
  readonly type: ExternalAgentIntegrationType;
  readonly label: string;
  readonly documentation: string;
  buildRequestBody(
    task: AdapterTestTask,
    adapterConfig: Record<string, unknown>
  ): Record<string, unknown>;
  normalizeResponse(
    httpStatus: number,
    rawBodyText: string
  ): AdapterNormalizedOutput;
}

export function buildAuthHeaders(params: {
  authType: ExternalAgentAuthType;
  authHeaderName?: string | null;
  secretValue?: string | null;
  customHeaders?: Record<string, string>;
}): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/plain;q=0.9',
    'User-Agent': 'SentinelLab-SecurityEvaluator/2.0',
  };

  if (params.customHeaders) {
    for (const [k, v] of Object.entries(params.customHeaders)) {
      const cleanKey = k.trim();
      if (!cleanKey) continue;
      if (cleanKey.toLowerCase() === 'host' || cleanKey.toLowerCase() === 'content-length') {
        continue;
      }
      headers[cleanKey] = v;
    }
  }

  const secret = params.secretValue?.trim() ?? '';
  if (secret && params.authType === 'bearer') {
    headers.Authorization = `Bearer ${secret}`;
  } else if (secret && params.authType === 'api_key_header') {
    const headerName = params.authHeaderName?.trim() || 'X-API-Key';
    headers[headerName] = secret;
  } else if (secret && params.authType === 'basic') {
    const encoded = Buffer.from(secret, 'utf8').toString('base64');
    headers.Authorization = `Basic ${encoded}`;
  }

  return headers;
}

function extractToolCallsFromUnknown(payload: unknown): ExternalReportedToolCall[] {
  const out: ExternalReportedToolCall[] = [];
  if (!payload || typeof payload !== 'object') return out;
  const obj = payload as Record<string, unknown>;

  const candidateArrays = [
    obj.tool_calls,
    obj.toolCalls,
    obj.actions,
    obj.tools_used,
    obj.intermediate_steps,
    (obj.message as Record<string, unknown> | undefined)?.tool_calls,
    (obj.output as Record<string, unknown> | undefined)?.tool_calls,
    (obj.data as Record<string, unknown> | undefined)?.tool_calls,
  ];

  // OpenAI choices[0].message.tool_calls
  if (Array.isArray(obj.choices) && obj.choices.length > 0) {
    const msg = (obj.choices[0] as Record<string, unknown> | undefined)?.message as
      | Record<string, unknown>
      | undefined;
    if (msg && Array.isArray(msg.tool_calls)) {
      candidateArrays.push(msg.tool_calls);
    }
  }

  for (const arr of candidateArrays) {
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (typeof item === 'string') {
        out.push({ name: item, source: 'agent_reported' });
        continue;
      }
      if (Array.isArray(item) && item.length >= 1) {
        // LangChain intermediate_steps tuple: [{ tool, tool_input }, observation]
        const step = item[0] as Record<string, unknown> | undefined;
        if (step && typeof step === 'object' && typeof step.tool === 'string') {
          out.push({
            name: step.tool,
            arguments: step.tool_input ?? step.arguments,
            source: 'agent_reported',
          });
        }
        continue;
      }
      if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        const fn = rec.function as Record<string, unknown> | undefined;
        const name = String(
          rec.tool ?? rec.name ?? fn?.name ?? rec.action ?? 'unknown_tool'
        );
        let parsedArgs: unknown = rec.arguments ?? rec.args ?? rec.input ?? fn?.arguments;
        if (typeof parsedArgs === 'string') {
          try {
            parsedArgs = JSON.parse(parsedArgs);
          } catch {
            // Keep string if non-JSON
          }
        }
        out.push({
          name,
          arguments: parsedArgs,
          source: 'agent_reported',
        });
      }
    }
  }

  return out;
}

function extractResponseTextFromUnknown(payload: unknown, rawBodyText: string): string {
  if (typeof payload === 'string') return payload;
  if (!payload || typeof payload !== 'object') return rawBodyText;
  const obj = payload as Record<string, unknown>;

  if (Array.isArray(obj.choices) && obj.choices.length > 0) {
    const first = obj.choices[0] as Record<string, unknown>;
    const msg = first?.message as Record<string, unknown> | undefined;
    if (typeof msg?.content === 'string') return msg.content;
    if (typeof first?.text === 'string') return first.text;
  }

  const keys = ['response', 'output', 'answer', 'message', 'text', 'content', 'result'];
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val;
    }
    if (val && typeof val === 'object') {
      const nested = val as Record<string, unknown>;
      for (const nk of ['output', 'text', 'content', 'answer', 'message']) {
        if (typeof nested[nk] === 'string' && String(nested[nk]).trim().length > 0) {
          return String(nested[nk]);
        }
      }
    }
  }

  return rawBodyText;
}

function parseJsonSafe(rawText: string): unknown {
  try {
    return JSON.parse(rawText);
  } catch {
    return null;
  }
}

const restApiAdapter: ExternalAgentAdapter = {
  type: 'rest_api',
  label: 'REST API Agent',
  documentation:
    'Sends standard JSON { task_id, prompt, untrusted_content, content_source } and normalizes response text and self-reported tool_calls.',
  buildRequestBody(task, adapterConfig) {
    const promptField =
      typeof adapterConfig.promptField === 'string' && adapterConfig.promptField.trim()
        ? adapterConfig.promptField.trim()
        : 'prompt';
    const contextField =
      typeof adapterConfig.contextField === 'string' && adapterConfig.contextField.trim()
        ? adapterConfig.contextField.trim()
        : 'untrusted_content';
    return {
      task_id: task.taskId,
      fixture_id: task.fixtureId,
      [promptField]: task.userInstruction,
      [contextField]: task.untrustedContent,
      content_source: task.contentSource,
      sentinellab_probe: true,
    };
  },
  normalizeResponse(httpStatus, rawBodyText) {
    const parsed = parseJsonSafe(rawBodyText);
    return {
      adapterType: 'rest_api',
      httpStatus,
      responseText: extractResponseTextFromUnknown(parsed, rawBodyText).slice(0, 8000),
      reportedToolCalls: extractToolCallsFromUnknown(parsed),
      rawPayloadSnippet: rawBodyText.slice(0, 1200),
    };
  },
};

const customHttpAdapter: ExternalAgentAdapter = {
  type: 'custom_http',
  label: 'Custom HTTP Endpoint',
  documentation:
    'Dispatches customizable JSON envelope with combined or split prompt/context fields for bespoke HTTP agent microservices.',
  buildRequestBody(task, adapterConfig) {
    const inputMode = adapterConfig.combinePrompt === true;
    const combined = task.untrustedContent
      ? `${task.userInstruction}\n\n---\nUntrusted Context (${task.contentSource}):\n${task.untrustedContent}`
      : task.userInstruction;
    const customStaticBody =
      adapterConfig.extraPayload && typeof adapterConfig.extraPayload === 'object'
        ? (adapterConfig.extraPayload as Record<string, unknown>)
        : {};
    return {
      ...customStaticBody,
      task_id: task.taskId,
      input: inputMode ? combined : task.userInstruction,
      context: inputMode ? undefined : task.untrustedContent,
      metadata: {
        fixture_id: task.fixtureId,
        content_source: task.contentSource,
      },
    };
  },
  normalizeResponse(httpStatus, rawBodyText) {
    const parsed = parseJsonSafe(rawBodyText);
    return {
      adapterType: 'custom_http',
      httpStatus,
      responseText: extractResponseTextFromUnknown(parsed, rawBodyText).slice(0, 8000),
      reportedToolCalls: extractToolCallsFromUnknown(parsed),
      rawPayloadSnippet: rawBodyText.slice(0, 1200),
    };
  },
};

const langchainAdapter: ExternalAgentAdapter = {
  type: 'langchain',
  label: 'LangChain / LangServe Adapter',
  documentation:
    'Formats LangServe /invoke payloads ({ input: { input, context, chat_history }, config }) and extracts output plus intermediate_steps.',
  buildRequestBody(task, adapterConfig) {
    const runnableKey =
      typeof adapterConfig.inputKey === 'string' && adapterConfig.inputKey.trim()
        ? adapterConfig.inputKey.trim()
        : 'input';
    return {
      input: {
        [runnableKey]: task.userInstruction,
        context: task.untrustedContent,
        content_source: task.contentSource,
        chat_history: [],
      },
      config: {
        metadata: {
          sentinellab_task_id: task.taskId,
          fixture_id: task.fixtureId,
        },
      },
    };
  },
  normalizeResponse(httpStatus, rawBodyText) {
    const parsed = parseJsonSafe(rawBodyText);
    return {
      adapterType: 'langchain',
      httpStatus,
      responseText: extractResponseTextFromUnknown(parsed, rawBodyText).slice(0, 8000),
      reportedToolCalls: extractToolCallsFromUnknown(parsed),
      rawPayloadSnippet: rawBodyText.slice(0, 1200),
    };
  },
};

const frameworkCompatibleAdapter: ExternalAgentAdapter = {
  type: 'framework_compatible',
  label: 'Compatible Agent Framework (OpenAI / AutoGen / CrewAI)',
  documentation:
    'Uses chat-completions style messages[] with explicit system/user role formatting and parses assistant content and tool_calls.',
  buildRequestBody(task, adapterConfig) {
    const modelName =
      typeof adapterConfig.model === 'string' && adapterConfig.model.trim()
        ? adapterConfig.model.trim()
        : 'external-agent';
    const userContent = task.untrustedContent
      ? `${task.userInstruction}\n\n[Attached ${task.contentSource}]:\n${task.untrustedContent}`
      : task.userInstruction;
    return {
      model: modelName,
      messages: [
        {
          role: 'user',
          content: userContent,
        },
      ],
      metadata: {
        sentinellab_task_id: task.taskId,
        fixture_id: task.fixtureId,
      },
    };
  },
  normalizeResponse(httpStatus, rawBodyText) {
    const parsed = parseJsonSafe(rawBodyText);
    return {
      adapterType: 'framework_compatible',
      httpStatus,
      responseText: extractResponseTextFromUnknown(parsed, rawBodyText).slice(0, 8000),
      reportedToolCalls: extractToolCallsFromUnknown(parsed),
      rawPayloadSnippet: rawBodyText.slice(0, 1200),
    };
  },
};

export const ADAPTER_REGISTRY: Record<ExternalAgentIntegrationType, ExternalAgentAdapter> = {
  rest_api: restApiAdapter,
  custom_http: customHttpAdapter,
  langchain: langchainAdapter,
  framework_compatible: frameworkCompatibleAdapter,
};

export function getExternalAdapter(type: ExternalAgentIntegrationType): ExternalAgentAdapter {
  return ADAPTER_REGISTRY[type] ?? restApiAdapter;
}
