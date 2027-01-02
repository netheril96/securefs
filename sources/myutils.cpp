#include "myutils.h"
#include "exceptions.h"
#include "logger.h"
#include "platform.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <absl/strings/str_format.h>

#include <cctype>
#include <cerrno>
#include <string.h>
#include <time.h>

namespace securefs
{
static void find_ids_helper(const std::string& current_dir,
                            std::unordered_set<id_type, id_hash>& result)
{
    id_type id;
    std::string hex(id_type::size() * 2, 0);
    auto callback = [&id, &result, &hex](std::string_view dir, std::string_view name, int type)
    {
        if (type != S_IFREG)
        {
            return;
        }
        if (!absl::EndsWithIgnoreCase(name, ".meta"))
        {
            return;
        }

        std::string total_name
            = absl::StrCat(dir, "/", name.substr(0, name.size() - strlen(".meta")));
        hex.assign(hex.size(), 0);
        ptrdiff_t i = hex.size() - 1, j = total_name.size() - 1;
        while (i >= 0 && j >= 0)
        {
            char namechar = total_name[j];
            if ((namechar >= '0' && namechar <= '9') || (namechar >= 'a' && namechar <= 'f'))
            {
                hex[i] = namechar;
                --i;
            }
            else if (namechar != '/' && namechar != '\\')
            {
                throw_runtime_error(
                    absl::StrFormat("File \"%s\" has extension .meta, but not a valid securefs "
                                    "meta filename. Please cleanup the underlying storage first.",
                                    total_name));
            }
            --j;
        }
        parse_hex(hex, id.data(), id.size());
        result.insert(id);
    };

    OSService::get_default().recursive_traverse(current_dir, callback);
}

std::unordered_set<id_type, id_hash> find_all_ids(const std::string& basedir)
{
    std::unordered_set<id_type, id_hash> result;
    find_ids_helper(basedir, result);
    return result;
}

void read_password_line_from_reader(const std::function<int()>& get_char,
                                    CryptoPP::AlignedSecByteBlock* output,
                                    size_t max_len)
{
    if (!output)
    {
        throwInvalidArgumentException("Password output buffer must not be null");
    }
    CryptoPP::AlignedSecByteBlock buffer(max_len);
    size_t bufsize = 0;

    while (true)
    {
        int c = get_char();
        if (c == '\r' || c == '\n' || c == EOF)
        {
            break;
        }
        if (bufsize < max_len)
        {
            buffer[bufsize] = static_cast<byte>(c);
            ++bufsize;
        }
        else
        {
            throw_runtime_error(absl::StrFormat("Password exceeds %zu characters", max_len));
        }
    }

    if (output->size() > 0)
    {
        CryptoPP::SecureWipeBuffer(output->data(), output->size());
    }
    output->resize(bufsize);
    if (bufsize > 0)
    {
        memcpy(output->data(), buffer.data(), bufsize);
    }
}

void get_user_input_until_enter_from_reader(const std::function<int()>& get_char, std::string* str)
{
    if (!str)
    {
        throwInvalidArgumentException("Output string must not be null");
    }
    str->clear();
    while (true)
    {
        int ch = get_char();
        if (ch == EOF)
        {
            return;
        }
        if (ch == '\r' || ch == '\n')
        {
            while (!str->empty() && isspace(static_cast<unsigned char>(str->back())))
                str->pop_back();
            str->push_back('\n');
            return;
        }
        else if (!str->empty() || !isspace(static_cast<unsigned char>(ch)))
        {
            str->push_back(static_cast<unsigned char>(ch));
        }
    }
}

std::string get_user_input_until_enter()
{
    std::string result;
    get_user_input_until_enter_from_reader([]() { return getchar(); }, &result);
    return result;
}

void respond_to_user_action_from_reader(
    const std::function<int()>& get_char,
    const absl::flat_hash_map<std::string, std::function<void(void)>>& actionMap)
{
    std::string cmd;
    while (true)
    {
        get_user_input_until_enter_from_reader(get_char, &cmd);
        if (cmd.empty() || cmd.back() != '\n')
        {
            // EOF
            return;
        }
        auto it = actionMap.find(cmd);
        if (it == actionMap.end())
        {
            puts("Invalid command");
            continue;
        }
        it->second();
        break;
    }
}

void respond_to_user_action(
    const absl::flat_hash_map<std::string, std::function<void(void)>>& actionMap)
{
    respond_to_user_action_from_reader([]() { return getchar(); }, actionMap);
}

size_t popcount(const byte* data, size_t size) noexcept
{
    static const size_t TABLE[256]
        = {0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3,
           4, 4, 5, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4,
           4, 5, 4, 5, 5, 6, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4,
           5, 3, 4, 4, 5, 4, 5, 5, 6, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5,
           4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2,
           3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5,
           5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4,
           5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 3, 4, 4, 5, 4, 5, 5, 6,
           4, 5, 5, 6, 5, 6, 6, 7, 4, 5, 5, 6, 5, 6, 6, 7, 5, 6, 6, 7, 6, 7, 7, 8};
    size_t res = 0;
    for (size_t i = 0; i < size; ++i)
        res += TABLE[data[i]];
    return res;
}

void warn_if_key_not_random(const byte* key, size_t size, const char* file, int line) noexcept
{
    if (size == 0)
        return;
    size_t pp = popcount(key, size);
    if (pp <= size || pp >= 7 * size)
    {
        WARN_LOG("Encounter a key with %g%% bits all ones, therefore not \"random enough\". "
                 "Please report as a bug (%s:%d).",
                 double(pp) / double(8 * size) * 100.0,
                 file,
                 line);
    }
}
}    // namespace securefs
