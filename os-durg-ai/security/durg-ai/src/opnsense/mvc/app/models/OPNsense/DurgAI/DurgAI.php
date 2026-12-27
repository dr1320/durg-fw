<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 */

namespace OPNsense\DurgAI;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class DurgAI extends BaseModel
{
    /**
     * Cross-field checks: the fields a backend needs are only required when
     * the plugin is enabled with that backend.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        if ((string)$this->general->enabled !== '1') {
            return $messages;
        }

        $backend = (string)$this->general->backend;
        if ($backend === 'remote') {
            foreach (['url', 'ca', 'client_cert', 'signing_pubkey'] as $field) {
                if ((string)$this->remote->$field === '') {
                    $messages->appendMessage(new Message(
                        gettext('Required for the remote backend.'),
                        'remote.' . $field
                    ));
                }
            }
        } elseif ($backend === 'local') {
            if ((string)$this->local->cores === '') {
                $messages->appendMessage(new Message(
                    gettext('Dedicate CPU cores to the model, e.g. 8-15. Keep them apart from the cores that process packets.'),
                    'local.cores'
                ));
            } elseif ((int)(string)$this->local->threads > $this->countCores((string)$this->local->cores)) {
                $messages->appendMessage(new Message(
                    gettext('Threads cannot exceed the number of dedicated cores.'),
                    'local.threads'
                ));
            }
        }

        return $messages;
    }

    private function countCores($list)
    {
        $count = 0;
        foreach (explode(',', $list) as $part) {
            if (strpos($part, '-') !== false) {
                list($lo, $hi) = explode('-', $part, 2);
                $count += max(0, (int)$hi - (int)$lo + 1);
            } elseif ($part !== '') {
                $count += 1;
            }
        }
        return $count;
    }
}
