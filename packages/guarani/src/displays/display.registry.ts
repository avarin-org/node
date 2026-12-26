import type { Constructor } from "@avarin/primitives/types";

import type { DisplayName } from "./display-name.type.ts";
import type { Display } from "./display.ts";
import { PageDisplay } from "./page/page.display.ts";
import { PopupDisplay } from "./popup/popup.display.ts";
import { TouchDisplay } from "./touch/touch.display.ts";
import { WapDisplay } from "./wap/wap.display.ts";

/**
 * Display Registry of the Identity Provider.
 */
export const DISPLAY_REGISTRY: Record<DisplayName, Constructor<Display>> = {
  page: PageDisplay,
  popup: PopupDisplay,
  touch: TouchDisplay,
  wap: WapDisplay,
};
