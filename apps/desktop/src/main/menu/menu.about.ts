import { BrowserWindow, clipboard, dialog, MenuItemConstructorOptions } from "electron";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";

import { flagEnabled } from "../../platform/flags";
import { VersionMain } from "../../platform/main/version.main";

import { IMenubarMenu } from "./menubar";

export class AboutMenu implements IMenubarMenu {
  readonly id: string = "about";

  get label(): string {
    return "";
  }

  get items(): MenuItemConstructorOptions[] {
    return [this.separator, this.aboutBitwarden];
  }

  private readonly _i18nService: I18nService;
  private readonly _window: BrowserWindow;
  private readonly _version: string;
  private readonly _versionMain: VersionMain;

  constructor(
    i18nService: I18nService,
    version: string,
    window: BrowserWindow,
    versionMain: VersionMain,
  ) {
    this._i18nService = i18nService;
    this._version = version;
    this._window = window;
    this._versionMain = versionMain;
  }

  private get separator(): MenuItemConstructorOptions {
    return { type: "separator" };
  }

  private get aboutBitwarden(): MenuItemConstructorOptions {
    return {
      id: "aboutBitwarden",
      label: this.localize("aboutBitwarden"),
      click: async () => {
        const sdkVersion = await this._versionMain.sdkVersion();
        const aboutInformation =
          this.localize("version", this._version) +
          "\nSDK " +
          sdkVersion +
          "\nShell " +
          process.versions.electron +
          "\nRenderer " +
          process.versions.chrome +
          "\nNode " +
          process.versions.node +
          "\nArchitecture " +
          process.arch;
        const productName = this.localize(
          flagEnabled("prereleaseBuild") ? "bitwardenBeta" : "bitwarden",
        );
        const result = await dialog.showMessageBox(this._window, {
          title: productName,
          message: productName,
          detail: aboutInformation,
          type: "info",
          noLink: true,
          buttons: [this.localize("ok"), this.localize("copy")],
        });
        if (result.response === 1) {
          await clipboard.writeText(aboutInformation);
        }
      },
    };
  }

  private localize(s: string, p?: string) {
    return this._i18nService.t(s, p);
  }
}
