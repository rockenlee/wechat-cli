"""应用上下文 — 单例持有配置、缓存、密钥等共享状态"""

import atexit
import json
import os
import platform

from .config import load_config, STATE_DIR
from .crypto import derive_macos_v2_image_key
from .db_cache import DBCache
from .key_utils import strip_key_metadata
from .messages import find_msg_db_keys


class AppContext:
    """每次 CLI 调用初始化一次，被所有命令共享。"""

    def __init__(self, config_path=None):
        self.cfg = load_config(config_path)
        self.db_dir = self.cfg["db_dir"]
        self.decrypted_dir = self.cfg["decrypted_dir"]
        self.keys_file = self.cfg["keys_file"]

        if not os.path.exists(self.keys_file):
            raise FileNotFoundError(
                f"密钥文件不存在: {self.keys_file}\n"
                "请运行: wechat-cli init"
            )

        with open(self.keys_file, encoding="utf-8") as f:
            full_keys = json.load(f)
        
        # 提取图片解密密钥
        self._image_aes_key = None
        self._image_key_checked = False
        img_info = full_keys.get("_image_aes_key")
        if isinstance(img_info, dict) and img_info.get("enc_key"):
            self._image_aes_key = img_info
            self._image_key_checked = True

        self.all_keys = strip_key_metadata(full_keys)

        self.cache = DBCache(self.all_keys, self.db_dir)
        atexit.register(self.cache.cleanup)

        self.msg_db_keys = find_msg_db_keys(self.all_keys)

        # 确保状态目录存在
        os.makedirs(STATE_DIR, exist_ok=True)

    @property
    def image_aes_key(self):
        if not self._image_key_checked:
            self._image_key_checked = True
            if self._image_aes_key is None and platform.system().lower() == "darwin":
                self._image_aes_key = derive_macos_v2_image_key(self.db_dir)
        return self._image_aes_key

    @image_aes_key.setter
    def image_aes_key(self, value):
        self._image_aes_key = value
        self._image_key_checked = True

    def display_name_fn(self, username, names):
        from .contacts import display_name_for_username
        return display_name_for_username(username, names, self.db_dir, self.cache, self.decrypted_dir)
