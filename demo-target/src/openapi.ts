export function buildOpenApiSpec(serverUrl = 'http://localhost:3000'): Record<string, unknown> {
  return {
    openapi: '3.0.3',
    info: {
      title: 'NorthStar Ledger API',
      version: '1.0.0',
      description: 'Multi-tenant settlement orders and transfers API for GhostUser chaos QA & OpenAPI contract fuzzing.',
    },
    servers: [{ url: serverUrl }],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'opaque',
        },
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          required: ['error', 'message'],
          properties: {
            error: { type: 'string' },
            message: { type: 'string' },
            retry_after_seconds: { type: 'integer' },
          },
        },
        LoginRequest: {
          type: 'object',
          required: ['email', 'password'],
          properties: {
            email: { type: 'string', format: 'email', maxLength: 120 },
            password: { type: 'string', minLength: 1, maxLength: 128 },
          },
        },
        LoginResponse: {
          type: 'object',
          required: ['token', 'csrf_token', 'user'],
          properties: {
            token: { type: 'string' },
            csrf_token: { type: 'string' },
            user: {
              type: 'object',
              required: ['id', 'email', 'name', 'tenant_id', 'balance_cents'],
              properties: {
                id: { type: 'string' },
                email: { type: 'string' },
                name: { type: 'string' },
                tenant_id: { type: 'string' },
                balance_cents: { type: 'integer', minimum: 0 },
              },
            },
          },
        },
        Order: {
          type: 'object',
          required: [
            'id',
            'tenant_id',
            'title',
            'amount_cents',
            'currency',
            'status',
            'notes',
            'scheduled_at',
            'version',
            'created_at',
            'updated_at',
          ],
          properties: {
            id: { type: 'string' },
            tenant_id: { type: 'string' },
            title: { type: 'string', minLength: 1, maxLength: 200 },
            amount_cents: { type: 'integer', minimum: 1, maximum: 100000000 },
            currency: { type: 'string', enum: ['CAD', 'USD', 'EUR'] },
            status: { type: 'string', enum: ['PENDING', 'APPROVED', 'SETTLED', 'CANCELLED'] },
            notes: { type: 'string', maxLength: 2000 },
            scheduled_at: { type: 'string' },
            version: { type: 'integer', minimum: 1 },
            created_at: { type: 'string' },
            updated_at: { type: 'string' },
          },
        },
        OrderListResponse: {
          type: 'object',
          required: ['items', 'total', 'limit', 'offset'],
          properties: {
            items: { type: 'array', items: { $ref: '#/components/schemas/Order' } },
            total: { type: 'integer', minimum: 0 },
            limit: { type: 'integer', minimum: 1, maximum: 100 },
            offset: { type: 'integer', minimum: 0, maximum: 1000000 },
          },
        },
        OrderCreate: {
          type: 'object',
          required: ['title', 'amount_cents'],
          additionalProperties: false,
          properties: {
            title: { type: 'string', minLength: 1, maxLength: 200, pattern: '\\S' },
            amount_cents: { type: 'integer', minimum: 1, maximum: 100000000 },
            currency: { type: 'string', enum: ['CAD', 'USD', 'EUR'] },
            notes: { type: 'string', maxLength: 2000 },
            scheduled_at: { type: 'string', format: 'date-time', maxLength: 64 },
          },
        },
        OrderPatch: {
          type: 'object',
          additionalProperties: false,
          properties: {
            title: { type: 'string', minLength: 1, maxLength: 200, pattern: '\\S' },
            amount_cents: { type: 'integer', minimum: 1, maximum: 100000000 },
            status: { type: 'string', enum: ['PENDING', 'APPROVED', 'SETTLED', 'CANCELLED'] },
            notes: { type: 'string', maxLength: 2000 },
            version: { type: 'integer', minimum: 1, maximum: 1000000 },
          },
        },
        Transfer: {
          type: 'object',
          required: [
            'id',
            'tenant_id',
            'from_user_id',
            'recipient',
            'amount_cents',
            'currency',
            'memo',
            'status',
            'balance_after_cents',
            'created_at',
          ],
          properties: {
            id: { type: 'string' },
            tenant_id: { type: 'string' },
            from_user_id: { type: 'string' },
            recipient: { type: 'string' },
            amount_cents: { type: 'integer', minimum: 1 },
            currency: { type: 'string', enum: ['CAD', 'USD', 'EUR'] },
            memo: { type: 'string' },
            idempotency_key: { type: 'string', nullable: true },
            status: { type: 'string', enum: ['COMPLETED'] },
            balance_after_cents: { type: 'integer', minimum: 0 },
            created_at: { type: 'string' },
          },
        },
        TransferCreate: {
          type: 'object',
          required: ['recipient', 'amount_cents'],
          additionalProperties: false,
          properties: {
            recipient: { type: 'string', minLength: 1, maxLength: 120, pattern: '\\S' },
            amount_cents: { type: 'integer', minimum: 1, maximum: 10000000 },
            currency: { type: 'string', enum: ['CAD', 'USD', 'EUR'] },
            memo: { type: 'string', maxLength: 500 },
          },
        },
      },
    },
    paths: {
      '/api/health': {
        get: {
          operationId: 'getHealth',
          summary: 'Health check',
          responses: {
            '200': {
              description: 'Healthy',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['status', 'service'],
                    properties: {
                      status: { type: 'string' },
                      service: { type: 'string' },
                      chaos_active: { type: 'array', items: { type: 'string' } },
                    },
                  },
                },
              },
            },
          },
        },
      },
      '/api/auth/login': {
        post: {
          operationId: 'login',
          summary: 'Authenticate and obtain bearer token + cookie',
          requestBody: {
            required: true,
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/LoginRequest' } },
            },
          },
          responses: {
            '200': {
              description: 'Authenticated',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/LoginResponse' } } },
            },
            '400': {
              description: 'Bad request',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Invalid credentials',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
      '/api/orders': {
        get: {
          operationId: 'listOrders',
          summary: 'List orders for authenticated tenant',
          security: [{ bearerAuth: [] }],
          parameters: [
            { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 100, default: 20 } },
            { name: 'offset', in: 'query', schema: { type: 'integer', minimum: 0, maximum: 1000000, default: 0 } },
            { name: 'status', in: 'query', schema: { type: 'string', enum: ['PENDING', 'APPROVED', 'SETTLED', 'CANCELLED'] } },
            { name: 'q', in: 'query', schema: { type: 'string', maxLength: 100 } },
          ],
          responses: {
            '200': {
              description: 'Paginated order list',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/OrderListResponse' } } },
            },
            '400': {
              description: 'Invalid pagination or filter query',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '429': {
              description: 'Rate limited',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
        post: {
          operationId: 'createOrder',
          summary: 'Create a settlement order',
          security: [{ bearerAuth: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/OrderCreate' } },
            },
          },
          responses: {
            '201': {
              description: 'Order created',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Order' } } },
              links: {
                GetCreatedOrder: {
                  operationId: 'getOrder',
                  parameters: { order_id: '$response.body#/id' },
                },
                PatchCreatedOrder: {
                  operationId: 'patchOrder',
                  parameters: { order_id: '$response.body#/id' },
                },
                DeleteCreatedOrder: {
                  operationId: 'deleteOrder',
                  parameters: { order_id: '$response.body#/id' },
                },
              },
            },
            '400': {
              description: 'Validation error',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '429': {
              description: 'Rate limited',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
      '/api/orders/{order_id}': {
        parameters: [
          {
            name: 'order_id',
            in: 'path',
            required: true,
            schema: { type: 'string', pattern: '^[a-zA-Z0-9_-]{1,64}$' },
          },
        ],
        get: {
          operationId: 'getOrder',
          summary: 'Fetch an order by ID',
          security: [{ bearerAuth: [] }],
          responses: {
            '200': {
              description: 'Order found',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Order' } } },
              links: {
                PatchFetchedOrder: {
                  operationId: 'patchOrder',
                  parameters: { order_id: '$response.body#/id' },
                },
                DeleteFetchedOrder: {
                  operationId: 'deleteOrder',
                  parameters: { order_id: '$response.body#/id' },
                },
              },
            },
            '400': {
              description: 'Invalid order_id format',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '403': {
              description: 'Forbidden cross-tenant access',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '404': {
              description: 'Not found',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
        patch: {
          operationId: 'patchOrder',
          summary: 'Update an order',
          security: [{ bearerAuth: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/OrderPatch' } },
            },
          },
          responses: {
            '200': {
              description: 'Order updated',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Order' } } },
            },
            '400': {
              description: 'Validation error',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '403': {
              description: 'Forbidden cross-tenant access',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '404': {
              description: 'Not found',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '409': {
              description: 'Optimistic lock conflict',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
        delete: {
          operationId: 'deleteOrder',
          summary: 'Delete an order',
          security: [{ bearerAuth: [] }],
          responses: {
            '204': { description: 'Deleted' },
            '400': {
              description: 'Invalid order_id format',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '403': {
              description: 'Forbidden',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '404': {
              description: 'Not found',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
      '/api/transfers': {
        get: {
          operationId: 'listTransfers',
          summary: 'List transfers for tenant',
          security: [{ bearerAuth: [] }],
          responses: {
            '200': {
              description: 'Transfer list',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['items', 'balance_cents'],
                    properties: {
                      items: { type: 'array', items: { $ref: '#/components/schemas/Transfer' } },
                      balance_cents: { type: 'integer', minimum: 0 },
                    },
                  },
                },
              },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
        post: {
          operationId: 'createTransfer',
          summary: 'Execute a ledger transfer with optional Idempotency-Key',
          security: [{ bearerAuth: [] }],
          parameters: [
            { name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string', maxLength: 128 } },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/TransferCreate' } },
            },
          },
          responses: {
            '201': {
              description: 'Transfer completed',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Transfer' } } },
            },
            '200': {
              description: 'Idempotent replay returned cached transfer',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Transfer' } } },
            },
            '400': {
              description: 'Validation error',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '401': {
              description: 'Unauthorized',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '409': {
              description: 'Insufficient funds',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            '429': {
              description: 'Rate limited',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
    },
  };
}
