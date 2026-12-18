import { handleGiftcodeRequest } from '../../../api/lib/giftcode-service.js';

export function onRequest(context) {
  return handleGiftcodeRequest(context.request, context.env);
}
